//! Latest safe snapshot per paired installation; memory only, bounded independently of prefs.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::sync::{Mutex, PoisonError};

use rs_pass_bridge::{Browser, DiagnosticSnapshot, ErrorCode};

use crate::prefs::PairedExtension;

const MAX_INSTALLATIONS: usize = 16;

struct Installation {
    token_hash: String,
    browser: Browser,
    snapshot: DiagnosticSnapshot,
}

#[derive(Default)]
pub(crate) struct ExtensionDiagnostics {
    snapshots: Mutex<VecDeque<Installation>>,
}

impl std::fmt::Debug for ExtensionDiagnostics {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExtensionDiagnostics")
            .finish_non_exhaustive()
    }
}

impl ExtensionDiagnostics {
    pub(crate) fn push(
        &self,
        token_hash: String,
        browser: Browser,
        snapshot: DiagnosticSnapshot,
    ) -> Result<(), ErrorCode> {
        if browser == Browser::Agent || !snapshot.is_valid() {
            return Err(ErrorCode::InvalidRequest);
        }
        let mut snapshots = self
            .snapshots
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        snapshots.retain(|entry| entry.token_hash != token_hash);
        snapshots.push_back(Installation {
            token_hash,
            browser,
            snapshot,
        });
        if snapshots.len() > MAX_INSTALLATIONS {
            snapshots.pop_front();
        }
        Ok(())
    }

    pub(crate) fn remove(&self, token_hash: &str) {
        self.snapshots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|entry| entry.token_hash != token_hash);
    }

    pub(crate) fn render(&self, paired: &[PairedExtension]) -> String {
        let snapshots = self
            .snapshots
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let current = snapshots.iter().filter(|snapshot| {
            paired
                .iter()
                .any(|p| p.is_valid() && p.token_hash == snapshot.token_hash)
        });
        let mut out = String::new();
        for (i, installation) in current.enumerate() {
            let _ = writeln!(
                out,
                "\n== extension {} ({}, version {}) ==",
                i + 1,
                super::handlers::browser_name(installation.browser),
                installation.snapshot.version
            );
            if installation.snapshot.entries.is_empty() {
                out.push_str("events: none\n");
            }
            for entry in &installation.snapshot.entries {
                if let Ok(line) = serde_json::to_string(entry) {
                    if let Some(code) = entry.diagnostic_code() {
                        let _ = writeln!(out, "{line} [{code}]");
                    } else {
                        let _ = writeln!(out, "{line}");
                    }
                }
            }
        }
        if out.is_empty() {
            out.push_str("extension diagnostics: none\n");
        }
        out
    }
}

#[cfg(test)]
mod tests;
