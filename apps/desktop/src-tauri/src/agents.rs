//! AI agents (`docs/product/ai-agents.md`, `docs/tech/ai-agents.md`): device setting, approvals
//! remembered per agent connection, the local use log. Requests arrive over the bridge
//! (`bridge/agent.rs`).

pub(crate) mod browser_fill;
#[cfg(desktop)]
pub(crate) mod dialog;
pub(crate) mod log;

use std::collections::BTreeSet;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use rs_pass_model::{CustomFieldId, ItemId, VaultId};
use serde::{Deserialize, Serialize};

/// Settings → AI agents, in `desktop.json`. Off, and no vault allowed, by default.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentPrefs {
    #[serde(default)]
    pub enabled: bool,
    /// Vault ids agents may search and use.
    #[serde(default)]
    pub vaults: Vec<String>,
    /// How long "Allow this command" lasts; 0 = [`DEFAULT_MINUTES`].
    #[serde(default)]
    pub approval_minutes: u32,
}

pub const DEFAULT_MINUTES: u32 = 15;
/// Offered in Settings; anything else is stored as the default.
pub const MINUTE_CHOICES: [u32; 4] = [5, 15, 30, 60];

impl AgentPrefs {
    pub fn minutes(&self) -> u32 {
        if MINUTE_CHOICES.contains(&self.approval_minutes) {
            self.approval_minutes
        } else {
            DEFAULT_MINUTES
        }
    }

    pub fn allows(&self, vault: rs_pass_model::VaultId) -> bool {
        self.vaults.contains(&vault.to_string())
    }
}

/// What the approval dialog shows; every text but `items` comes from the agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentAsk {
    /// Name the agent reported (MCP client name); not verified.
    pub agent: String,
    pub action: AskAction,
    /// "Title (vault): field" lines from the vault.
    pub items: Vec<String>,
    /// Length "Allow this command" offers; `None`: once or deny only (writes).
    pub remember: Option<Duration>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AskAction {
    Run {
        command: String,
        cwd: String,
    },
    Fill {
        browser: String,
        url: String,
        frame: Option<rs_pass_bridge::BrowserFrame>,
    },
    Create {
        replace: bool,
        website: Option<String>,
        /// Set on a new login, or on one without a username.
        username: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Approval {
    Deny,
    Once,
    /// This agent connection, command and bindings, until then.
    For(Duration),
}

/// One resolved field and its environment variable, or temp file (`None`).
pub type GrantKey = (Option<String>, VaultId, ItemId, GrantField);

/// Built-in aliases and custom labels follow different lookup rules. Custom UUIDs alone
/// cannot distinguish malformed legacy records containing duplicate IDs.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum GrantField {
    BuiltIn(String),
    Custom {
        id: Option<CustomFieldId>,
        label: String,
    },
}

impl std::fmt::Debug for GrantField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::BuiltIn(_) => "GrantField::BuiltIn(..)",
            Self::Custom { .. } => "GrantField::Custom { .. }",
        })
    }
}

/// Full request identity, before dialog sanitization or truncation. The MCP client encodes
/// program and argument boundaries in `command` with shell quoting; no shell executes it.
#[derive(Clone, PartialEq, Eq)]
pub struct RunGrant {
    pub command: String,
    pub cwd: String,
    pub bindings: BTreeSet<GrantKey>,
}

impl std::fmt::Debug for RunGrant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunGrant")
            .field("bindings", &self.bindings.len())
            .finish_non_exhaustive()
    }
}

/// One agent connection (one `rs-pass mcp` process), exact command, folder and bindings,
/// until expiry or the next lock / unlock (`generation`).
#[derive(Debug, Default)]
pub struct Grants(Mutex<Vec<Grant>>);

#[derive(Debug)]
struct Grant {
    conn: u64,
    generation: u64,
    run: RunGrant,
    until: Instant,
}

impl Grants {
    pub fn covers(&self, conn: u64, generation: u64, run: &RunGrant) -> bool {
        let now = Instant::now();
        let mut grants = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        grants.retain(|g| g.generation == generation && g.until > now);
        grants.iter().any(|g| g.conn == conn && &g.run == run)
    }

    pub fn add(&self, conn: u64, generation: u64, run: RunGrant, length: Duration) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Grant {
                conn,
                generation,
                run,
                until: Instant::now() + length,
            });
    }
}

/// Agent-supplied text for a dialog line: control characters dropped, at most `max` chars.
pub fn shown(text: &str, max: usize) -> String {
    let clean: String = text
        .chars()
        .map(|c| if hides_text(c) { ' ' } else { c })
        .collect();
    let clean = clean.trim();
    if clean.chars().count() <= max {
        return clean.to_owned();
    }
    let cut: String = clean.chars().take(max).collect();
    format!("{cut}…")
}

/// Control (Cc) and invisible format characters (Cf: bidi overrides and isolates, zero-width,
/// soft hyphen, tags) and line / paragraph separators: they reorder, hide or split what the
/// dialog shows.
fn hides_text(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{206F}'
                | '\u{FEFF}'
                | '\u{FFF9}'..='\u{FFFB}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_grant_covers_only_its_connection_session_and_lifetime() {
        let grants = Grants::default();
        let item = ItemId::new_random();
        let run = RunGrant {
            command: "env".into(),
            cwd: "/tmp".into(),
            bindings: BTreeSet::from([(
                Some("USER".into()),
                VaultId::new_random(),
                item,
                GrantField::BuiltIn("username".into()),
            )]),
        };
        grants.add(1, 7, run.clone(), Duration::from_mins(15));
        assert!(grants.covers(1, 7, &run));
        assert!(!grants.covers(2, 7, &run), "other agent");
        let mut other_vault = run.clone();
        let (destination, _, item, field) = other_vault.bindings.pop_first().expect("binding");
        other_vault
            .bindings
            .insert((destination, VaultId::new_random(), item, field));
        assert!(!grants.covers(1, 7, &other_vault), "other vault");
        assert!(!grants.covers(1, 8, &run), "after lock");
        grants.add(3, 7, run.clone(), Duration::ZERO);
        assert!(!grants.covers(3, 7, &run), "expired");
    }

    #[test]
    fn agent_text_is_one_bounded_line() {
        assert_eq!(shown("a\nb\u{1b}[31m", 50), "a b [31m");
        assert_eq!(
            shown("rm\u{202E}fdp.exe\u{2066}x\u{200B}y\u{2028}z", 50),
            "rm fdp.exe x y z"
        );
        assert_eq!(shown("abcdef", 3), "abc…");
    }
}
