//! Per-signature approval: the CLI prompts on the terminal, the desktop app shows a dialog.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use rs_pass_model::ItemId;

use crate::peer::Peer;

/// What the user is asked to approve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalRequest {
    pub key_title: String,
    pub fingerprint: String,
    /// Item host pattern that matched the destination (via `session-bind`), if known.
    pub host: Option<String>,
    /// Destination server key fingerprint from `session-bind`, if the client sent one.
    pub destination: Option<String>,
    /// Request arrives through agent forwarding: always asked, never remembered.
    pub forwarded: bool,
    /// Connecting client (pid from Unix peer credentials, start time and executable), if known.
    pub peer: Option<Peer>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Approval {
    Deny,
    Once,
    /// Also approve further signatures of this key for the same process (pid + start time)
    /// for this long. Ignored for forwarded requests and processes without a known start time.
    ForProcess(Duration),
}

/// Blocking: the agent calls it on a blocking thread.
pub trait Approver: Send + Sync + 'static {
    fn approve(&self, request: &ApprovalRequest) -> Approval;

    /// Current signing policy. A change invalidates prior grants and pending signatures.
    /// A stopped listener refuses requests on already connected sockets.
    fn policy_version(&self) -> Option<u64> {
        Some(0)
    }
}

type ProcessKey = (i32, u64, ItemId);

#[derive(Debug)]
struct Grant {
    version: u64,
    until: Instant,
}

/// Remembered approvals per (pid, process start time, key).
#[derive(Debug, Default)]
pub(crate) struct Remembered(Mutex<HashMap<ProcessKey, Grant>>);

impl Remembered {
    pub(crate) fn allows(&self, peer: Option<&Peer>, item: ItemId, version: u64) -> bool {
        let (Some((pid, start)), Ok(map)) = (peer.and_then(Peer::identity), self.0.lock()) else {
            return false;
        };
        map.get(&(pid, start, item))
            .is_some_and(|grant| grant.version == version && Instant::now() < grant.until)
    }

    pub(crate) fn remember(&self, peer: Option<&Peer>, item: ItemId, version: u64, for_: Duration) {
        if let (Some((pid, start)), Ok(mut map)) = (peer.and_then(Peer::identity), self.0.lock()) {
            let now = Instant::now();
            map.retain(|_, grant| grant.version == version && grant.until > now);
            map.insert(
                (pid, start, item),
                Grant {
                    version,
                    until: now + for_,
                },
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(pid: i32, start_time: Option<u64>) -> Peer {
        Peer {
            pid,
            start_time,
            exe: None,
        }
    }

    #[test]
    fn remembered_only_for_same_pid_and_start_time() {
        let remembered = Remembered::default();
        let item = ItemId::new_random();
        remembered.remember(Some(&peer(42, Some(100))), item, 0, Duration::from_secs(60));
        assert!(remembered.allows(Some(&peer(42, Some(100))), item, 0));
        assert!(
            !remembered.allows(Some(&peer(42, Some(101))), item, 0),
            "pid reused by a new process"
        );
        assert!(!remembered.allows(Some(&peer(43, Some(100))), item, 0));
        assert!(!remembered.allows(None, item, 0));
    }

    #[test]
    fn unknown_start_time_is_never_remembered() {
        let remembered = Remembered::default();
        let item = ItemId::new_random();
        remembered.remember(Some(&peer(42, None)), item, 0, Duration::from_secs(60));
        assert!(!remembered.allows(Some(&peer(42, None)), item, 0));
    }
}
