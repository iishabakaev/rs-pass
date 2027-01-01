//! AI agent calls (`rs-pass mcp`, `docs/tech/ai-agents.md`): results sent to a peer that
//! connected as [`crate::Browser::Agent`]. Index-tier data only, except [`AgentValues`].

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// An explicitly selected embedded browser frame; the top-level URL stays separate.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserFrame {
    pub id: u32,
    pub url: String,
}

impl std::fmt::Debug for BrowserFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrowserFrame")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// Browser acknowledgement only; a lost response may follow a completed fill.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserFillStatus {
    Filled,
    NotFilled,
    Unknown,
}

/// `agent_fill` result. No credentials or internal delivery ticket reach the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentFilled {
    pub status: BrowserFillStatus,
}

/// An unclaimed macOS Safari fill for the active top-level URL in the poll.
#[derive(Clone, Serialize, Deserialize)]
pub struct SafariFillTicket {
    pub ticket: String,
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frame: Option<BrowserFrame>,
    pub remaining_ms: u64,
}

impl std::fmt::Debug for SafariFillTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SafariFillTicket").finish_non_exhaustive()
    }
}

/// One value `agent_run` asks for: an environment variable, or the temp file (`name` absent).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunInput {
    #[serde(default)]
    pub name: Option<String>,
    pub reference: String,
}

/// Whether `name` may carry a value into an agent's command: a variable name
/// (`[A-Za-z_][A-Za-z0-9_]*`) that no loader, shell or interpreter reads as code, options or a
/// search path (`LD_*`, `DYLD_*`, `PATH`, `BASH_ENV`, `NODE_OPTIONS`, `*_COMMAND`, …). Case-
/// insensitive: Windows names are.
#[must_use]
pub fn env_name_allowed(name: &str) -> bool {
    const REFUSED: [&str; 40] = [
        "PATH",
        "ENV",
        "BASH_ENV",
        "IFS",
        "CDPATH",
        "SHELL",
        "SHELLOPTS",
        "BASHOPTS",
        "PS1",
        "PS2",
        "PS4",
        "ZDOTDIR",
        "HOME",
        "TMPDIR",
        "NODE_OPTIONS",
        "NODE_PATH",
        "PYTHONPATH",
        "PYTHONHOME",
        "PYTHONSTARTUP",
        "PYTHONINSPECT",
        "PERL5OPT",
        "PERL5LIB",
        "PERLLIB",
        "RUBYOPT",
        "RUBYLIB",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "JDK_JAVA_OPTIONS",
        "CLASSPATH",
        "EDITOR",
        "VISUAL",
        "PAGER",
        "GIT_PAGER",
        "LESSOPEN",
        "LESSCLOSE",
        "BROWSER",
        "SSH_ASKPASS",
        "GIT_ASKPASS",
        "SUDO_ASKPASS",
        "GIT_EXEC_PATH",
    ];
    const PREFIXES: [&str; 4] = ["LD_", "DYLD_", "GIT_CONFIG", "RS_PASS_"];
    let mut chars = name.chars();
    let syntax = chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
    let upper = name.to_ascii_uppercase();
    syntax
        && !REFUSED.contains(&upper.as_str())
        && !PREFIXES.iter().any(|p| upper.starts_with(p))
        && !upper.ends_with("_COMMAND")
}

/// `agent_search` result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentSearchResult {
    pub items: Vec<AgentItem>,
}

/// An item of an allowed vault as an agent sees it: no secret, no notes or custom text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentItem {
    pub id: String,
    pub vault: String,
    pub vault_name: String,
    pub title: String,
    /// Item type, e.g. `login`.
    pub kind: String,
    pub username: Option<String>,
    pub websites: Vec<String>,
    pub tags: Vec<String>,
    /// Names of the fields that hold a value, as references name them (`password`, `totp`,
    /// `notes`, custom field labels).
    pub fields: Vec<String>,
}

/// `agent_run` result: one value per requested reference, in order. Encode with
/// [`crate::Response::encode_result`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentValues {
    pub values: Vec<Zeroizing<String>>,
}

impl std::fmt::Debug for AgentValues {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "AgentValues({} values)", self.values.len())
    }
}

/// `agent_create` result: where the generated password went, never the value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentCreated {
    pub id: String,
    pub vault: String,
    pub title: String,
    /// `false`: a new login; `true`: the password of an existing login was replaced.
    pub replaced: bool,
}

#[cfg(test)]
mod tests {
    use super::env_name_allowed;

    #[test]
    fn code_and_search_path_variables_are_refused() {
        for ok in ["API_KEY", "aws_secret", "_TOKEN"] {
            assert!(env_name_allowed(ok), "{ok}");
        }
        for refused in [
            "LD_PRELOAD",
            "DYLD_INSERT_LIBRARIES",
            "PATH",
            "path",
            "BASH_ENV",
            "GIT_SSH_COMMAND",
            "PROMPT_COMMAND",
            "NODE_OPTIONS",
            "GIT_CONFIG_PARAMETERS",
            "1X",
            "A-B",
            "",
        ] {
            assert!(!env_name_allowed(refused), "{refused}");
        }
    }
}
