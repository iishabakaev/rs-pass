//! MCP tools. Descriptions and results state facts only; vault text reaches the agent as JSON
//! data, never as part of a description (`docs/tech/ai-agents.md` § Prompt injection).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ContentBlock, Implementation, ServerCapabilities, ServerConfig};
use rmcp::schemars::JsonSchema;
use rmcp::{ErrorData, Peer, RoleServer, ServerHandler, tool, tool_handler, tool_router};
use rs_pass_bridge::{
    AgentCreated, AgentFilled, AgentSearchResult, AgentValues, Browser, BrowserFillStatus,
    BrowserFrame, Call, RunInput, env_name_allowed,
};
use rs_pass_diagnostics::{Cause, Code, Component, Step};
use serde::Deserialize;
use serde::de::DeserializeOwned;

use super::desktop::{Desktop, Failure};
use super::run::{self, DEFAULT_TIMEOUT, MAX_TIMEOUT, Program};

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub(crate) struct SearchParams {
    /// Matched against title, username, websites and tags; empty lists every item.
    #[serde(default)]
    query: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub(crate) struct RunParams {
    /// Program and arguments, run without a shell. `{}` in an argument is the path of the
    /// temporary file of `file`.
    command: Vec<String>,
    /// Environment variable name to `rs-pass://<vault id or ->/<item id or exact title>/<field>`.
    /// Variables that loaders, shells or interpreters run or search (`LD_*`, `DYLD_*`, `PATH`,
    /// `BASH_ENV`, `NODE_OPTIONS`, `*_COMMAND`, …) are refused.
    #[serde(default)]
    env: BTreeMap<String, String>,
    /// Reference whose value is written to a temporary file (mode 0600), removed after exit.
    #[serde(default)]
    file: Option<String>,
    /// Working directory, absolute or relative to the directory `rs-pass mcp` started in
    /// (default).
    #[serde(default)]
    cwd: Option<String>,
    /// Seconds before the program and its child processes are killed (their output is then
    /// dropped); default 120, at most 600.
    #[serde(default)]
    timeout_secs: Option<u64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub(crate) struct CreateParams {
    /// Title of a new login; default: the website's host.
    #[serde(default)]
    title: Option<String>,
    /// Website of a new login.
    #[serde(default)]
    website: Option<String>,
    #[serde(default)]
    username: Option<String>,
    /// Vault id (or unique prefix) of a new login; default: the first allowed vault.
    #[serde(default)]
    vault: Option<String>,
    /// Existing login whose password is replaced (the old one stays in its history).
    #[serde(default)]
    item_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(rename_all = "snake_case")]
pub(crate) enum FillBrowser {
    Chrome,
    Firefox,
    Safari,
}

#[derive(Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct FrameParams {
    /// Positive browser frame ID of the intended embedded frame; never a substitute frame.
    #[schemars(range(min = 1, max = 2_147_483_647))]
    id: u32,
    /// Complete current HTTP(S) URL of that frame, at most 2048 bytes.
    url: String,
}

impl std::fmt::Debug for FrameParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FrameParams")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub(crate) struct FillParams {
    /// Full id of a login in an allowed vault, as returned by search.
    item_id: String,
    /// Complete current HTTP(S) URL of the active top-level tab, at most 2048 bytes.
    url: String,
    /// Paired Chrome-family, Firefox or macOS Safari extension.
    browser: FillBrowser,
    /// Optional explicit embedded frame. Both the top-level and frame URLs must match the
    /// login's existing URL rules; native approval shows both complete URLs and the frame ID.
    #[serde(default)]
    frame: Option<FrameParams>,
}

#[derive(Debug, Clone)]
pub(crate) struct Server {
    backend: Arc<Backend>,
    cwd: PathBuf,
    closed: tokio::sync::watch::Receiver<()>,
    tool_router: ToolRouter<Self>,
}

#[derive(Debug)]
pub(super) enum Backend {
    Desktop(Desktop),
    Session(PathBuf),
}

impl Server {
    pub(super) fn new(
        backend: Backend,
        cwd: PathBuf,
        closed: tokio::sync::watch::Receiver<()>,
    ) -> Self {
        let mut tool_router = Self::tool_router();
        if matches!(&backend, Backend::Session(_)) {
            tool_router.remove_route("create_login");
            tool_router.remove_route("fill_in_browser");
        }
        Self {
            backend: Arc::new(backend),
            cwd,
            closed,
            tool_router,
        }
    }

    /// The MCP client's name from `initialize`: the agent the desktop names in its dialogs.
    fn agent(peer: &Peer<RoleServer>) -> String {
        peer.peer_info()
            .map(|info| info.client_info.name.clone())
            .filter(|name| !name.trim().is_empty())
            .unwrap_or_else(|| "unknown agent".to_owned())
    }

    async fn ask<T: DeserializeOwned + Send + 'static>(
        &self,
        peer: &Peer<RoleServer>,
        call: Call,
    ) -> Result<T, Failure> {
        let backend = Arc::clone(&self.backend);
        let agent = Self::agent(peer);
        let answer = tokio::task::spawn_blocking(move || match backend.as_ref() {
            Backend::Desktop(desktop) => desktop.call(&agent, &call),
            Backend::Session(socket) => crate::session::agent::mcp(socket, &call),
        })
        .await
        .unwrap_or(Err(Failure::Unreachable));
        if let Some(cause) = answer.as_ref().err().and_then(Failure::cause) {
            log_failure(cause);
        }
        answer
    }
}

fn log_failure(cause: Cause) {
    let code = Code {
        component: Component::Cli,
        step: Step::Mcp,
        cause,
    };
    tracing::warn!(%code, "MCP tool failed");
}

fn invalid_input(message: impl Into<String>) -> String {
    log_failure(Cause::named("TOOL", "INVALID"));
    message.into()
}

fn incomplete_reply() -> String {
    log_failure(Cause::named("BRIDGE", "INVALID"));
    "rs-pass answered with fewer values than asked.".into()
}

fn text(body: String) -> CallToolResult {
    CallToolResult::success(vec![ContentBlock::text(body)])
}

fn failed(body: impl Into<String>) -> CallToolResult {
    CallToolResult::error(vec![ContentBlock::text(body.into())])
}

fn json(value: &impl serde::Serialize) -> CallToolResult {
    if let Ok(body) = serde_json::to_string_pretty(value) {
        text(body)
    } else {
        log_failure(Cause::named("TOOL", "ENCODE"));
        failed("rs-pass could not encode the result.")
    }
}

#[tool_router]
impl Server {
    #[tool(
        description = "Finds items in the rs-pass vaults the user allowed for AI agents. Returns \
                       per item: id, vault id and name, title, type, username, websites, tags and \
                       the names of fields that hold a value. Never returns a secret value, notes \
                       or custom field text.",
        annotations(read_only_hint = true)
    )]
    async fn search(
        &self,
        Parameters(params): Parameters<SearchParams>,
        peer: Peer<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let call = Call::AgentSearch {
            query: params.query,
        };
        Ok(match self.ask::<AgentSearchResult>(&peer, call).await {
            Ok(found) => json(&found.items),
            Err(e) => failed(e.text()),
        })
    }

    #[tool(
        description = "Runs a program with values from rs-pass in environment variables and/or a \
                       temporary file, named by rs-pass://<vault id or ->/<item id or exact \
                       title>/<field> references (field names as search lists them; totp is the \
                       current one-time code). Requires native approval or a matching unlock \
                       session policy grant. Returns exit code, stdout and stderr (64 KiB each), with every \
                       injected value replaced by ********; encoded or transformed values are \
                       not recognized."
    )]
    async fn run_with_secrets(
        &self,
        Parameters(params): Parameters<RunParams>,
        peer: Peer<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        // On this single-thread runtime, check EOF before every poll, including the one
        // that could take a late approval straight through to spawn or release the job.
        let mut closed = self.closed.clone();
        let result = tokio::select! {
            biased;
            _ = closed.changed() => return Ok(failed("MCP input closed.")),
            result = self.run(params, &peer) => result,
        };
        Ok(match result {
            Ok(outcome) => {
                if outcome.timed_out {
                    log_failure(Cause::named("TOOL", "TIMEOUT"));
                }
                json(&outcome)
            }
            Err(message) => failed(message),
        })
    }

    #[tool(
        description = "Saves a newly generated password (the desktop generator settings) into a \
                       new login, or into the existing login item_id. The user approves in the \
                       rs-pass desktop app. Returns the item id, vault, title and a reference to \
                       the password for run_with_secrets; never the password."
    )]
    async fn create_login(
        &self,
        Parameters(params): Parameters<CreateParams>,
        peer: Peer<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let call = Call::AgentCreate {
            title: params.title,
            website: params.website,
            username: params.username,
            vault: params.vault,
            item_id: params.item_id,
        };
        Ok(match self.ask::<AgentCreated>(&peer, call).await {
            Ok(created) => json(&serde_json::json!({
                "id": created.id,
                "vault": created.vault,
                "title": created.title,
                "replaced": created.replaced,
                "reference": format!("rs-pass://{}/{}/password", created.vault, created.id),
            })),
            Err(e) => failed(e.text()),
        })
    }

    #[tool(
        description = "Fills a login into the active tab of a paired Chrome-family, Firefox \
                       or macOS Safari extension, or its explicitly selected embedded frame. The \
                       complete current tab URL must exactly match url. Optional frame names \
                       a positive browser frame id and full current frame URL; no substitute \
                       frame is selected. Both URLs must match the login's existing URL rules. \
                       Each request needs native \
                       Allow once approval. Secrets go directly from rs-pass to the extension \
                       and page, never to the agent. No navigation or form \
                       submission occurs. Returns only status: filled, not_filled or unknown. \
                       Filled reports fields set, not sign-in success. Unknown means a fill \
                       may have happened. Requests are never retried automatically."
    )]
    async fn fill_in_browser(
        &self,
        Parameters(params): Parameters<FillParams>,
        peer: Peer<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        if params
            .frame
            .as_ref()
            .is_some_and(|f| !(1..=2_147_483_647).contains(&f.id))
        {
            return Ok(failed(invalid_input(
                "frame id must be between 1 and 2147483647.",
            )));
        }
        let browser = match params.browser {
            FillBrowser::Chrome => Browser::Chrome,
            FillBrowser::Firefox => Browser::Firefox,
            FillBrowser::Safari => Browser::Safari,
        };
        let call = match params.frame {
            Some(frame) => Call::AgentFillFrame {
                item_id: params.item_id,
                url: params.url,
                browser,
                frame: BrowserFrame {
                    id: frame.id,
                    url: frame.url,
                },
            },
            None => Call::AgentFill {
                item_id: params.item_id,
                url: params.url,
                browser,
            },
        };
        Ok(match self.ask::<AgentFilled>(&peer, call).await {
            Ok(filled) => json(&filled),
            Err(Failure::Unreachable | Failure::NoAnswer) => json(&AgentFilled {
                status: BrowserFillStatus::Unknown,
            }),
            Err(e) => failed(e.text()),
        })
    }
}

impl Server {
    async fn run(
        &self,
        params: RunParams,
        peer: &Peer<RoleServer>,
    ) -> Result<run::Outcome, String> {
        if params.command.is_empty() {
            return Err(invalid_input("command is empty."));
        }
        if params.env.is_empty() && params.file.is_none() {
            return Err(invalid_input("neither env nor file names a reference."));
        }
        if let Some(bad) = params.env.keys().find(|k| !env_name_allowed(k)) {
            return Err(invalid_input(format!(
                "{bad:?} is refused: not a variable name, or a variable that loaders, shells or \
                 interpreters read as code, options or a search path (LD_*, DYLD_*, PATH, \
                 BASH_ENV, NODE_OPTIONS, *_COMMAND and similar)."
            )));
        }
        let timeout = params
            .timeout_secs
            .map_or(DEFAULT_TIMEOUT, Duration::from_secs)
            .min(MAX_TIMEOUT);
        let cwd = params
            .cwd
            .as_deref()
            .map_or_else(|| self.cwd.clone(), |c| self.cwd.join(c));
        let inherit_env = matches!(self.backend.as_ref(), Backend::Desktop(_));
        if !inherit_env && cwd.to_str().is_none() {
            return Err(invalid_input("The working directory is not valid UTF-8."));
        }
        let mut inputs: Vec<RunInput> = params
            .env
            .iter()
            .map(|(name, reference)| RunInput {
                name: Some(name.clone()),
                reference: reference.clone(),
            })
            .collect();
        inputs.extend(params.file.iter().map(|reference| RunInput {
            name: None,
            reference: reference.clone(),
        }));
        let call = Call::AgentRun {
            command: shell_words(&params.command),
            cwd: cwd.display().to_string(),
            inputs,
        };
        let mut values = self
            .ask::<AgentValues>(peer, call)
            .await
            .map_err(|e| e.text())?
            .values
            .into_iter();
        let env = params
            .env
            .into_keys()
            .map(|name| values.next().map(|v| (name, v)))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(incomplete_reply)?;
        let file = if params.file.is_some() {
            Some(values.next().ok_or_else(incomplete_reply)?)
        } else {
            None
        };
        run::run(Program {
            argv: &params.command,
            cwd: &cwd,
            env,
            file,
            timeout,
            inherit_env,
        })
        .await
        .inspect_err(|e| {
            log_failure(Cause::of(e.as_ref()).unwrap_or(Cause::named("TOOL", "EXEC")));
        })
        .map_err(|e| format!("{e:#}"))
    }
}

/// The command as the approval dialog shows it: arguments with spaces or quotes single-quoted.
pub(crate) fn shell_words(argv: &[String]) -> String {
    argv.iter()
        .map(|a| {
            if !a.is_empty()
                && a.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-_./:=@%+,{}".contains(c))
            {
                a.clone()
            } else {
                format!("'{}'", a.replace('\'', r"'\''"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[tool_handler(router = self.tool_router)]
#[expect(
    clippy::unused_async_trait_impl,
    reason = "generated by `tool_handler`"
)]
impl ServerHandler for Server {
    fn get_info(&self) -> ServerConfig {
        let mut config = ServerConfig::new(ServerCapabilities::builder().enable_tools().build());
        config.server_info = Implementation::new("rs-pass", env!("CARGO_PKG_VERSION"));
        config
    }
}
