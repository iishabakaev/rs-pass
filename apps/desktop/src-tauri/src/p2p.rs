//! P2P runtime (`docs/product/desktop.md` § Sync, `docs/tech/sync.md` § P2P transport): one
//! endpoint per P2P vault while unlocked (peers pull from it), and the pairing in progress.
//! Endpoints own a tokio runtime, so they are stopped on a plain thread, never on Tauri's.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rs_pass_model::VaultId;
use rs_pass_vault::{Joining, Node, VaultSource};
use zeroize::Zeroizing;

use crate::error::{CommandResult, ErrorCode};
use crate::state::Session;

/// A served vault: its endpoint and the log source the endpoint reads.
#[derive(Clone)]
pub struct Served {
    pub node: Arc<Node>,
    pub source: Arc<VaultSource>,
    offering: Arc<Mutex<bool>>,
}

/// One native approval can only authorize the pending package it opened on this endpoint.
pub struct OfferLease(Arc<Mutex<bool>>);

impl Drop for OfferLease {
    fn drop(&mut self) {
        *guard(&self.0) = false;
    }
}

impl Served {
    pub fn offer_lease(&self) -> CommandResult<OfferLease> {
        let mut active = guard(&self.offering);
        if *active {
            return Err(ErrorCode::PairingFailed.into());
        }
        *active = true;
        Ok(OfferLease(Arc::clone(&self.offering)))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum JoinIntent {
    Device,
    Member,
}

/// Recipient side of a pairing, pinned to the session and the current attempt.
pub struct JoinState {
    pub joining: Joining,
    pub intent: JoinIntent,
    pub generation: u64,
    pub attempt: u64,
    /// Join file (and Secret Key only for own-device pairing), after both approvals.
    pub package: Option<Zeroizing<Vec<u8>>>,
}

#[derive(Default)]
pub struct JoinSlot {
    pub attempt: u64,
    pub state: Option<JoinState>,
}

impl JoinSlot {
    /// Invalidates even a confirmation temporarily taken out while awaiting the peer.
    pub fn cancel(&mut self) -> Option<JoinState> {
        self.attempt = self.attempt.wrapping_add(1);
        self.state.take()
    }
}

#[derive(Default)]
pub struct P2pRuntime {
    nodes: Mutex<HashMap<VaultId, Served>>,
    pub joining: Mutex<JoinSlot>,
}

impl std::fmt::Debug for P2pRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("P2pRuntime").finish_non_exhaustive()
    }
}

pub fn guard<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl P2pRuntime {
    /// The running endpoint of `vault`, started if needed (the vault must be in P2P mode).
    pub fn served(&self, s: &Session, vault: VaultId) -> CommandResult<Served> {
        if let Some(served) = guard(&self.nodes).get(&vault) {
            return Ok(served.clone());
        }
        let source = VaultSource::new();
        let node = s.with_vault_id(vault, |v| Ok(v.start_p2p_node(&source)?))?;
        let served = Served {
            node: Arc::new(node),
            source,
            offering: Arc::default(),
        };
        let mut nodes = guard(&self.nodes);
        if let Some(raced) = nodes.get(&vault) {
            let raced = raced.clone();
            drop(nodes);
            stop(served.node);
            return Ok(raced);
        }
        nodes.insert(vault, served.clone());
        Ok(served)
    }

    /// Stop `vault`'s endpoint (detached, settings changed).
    pub fn stop(&self, vault: VaultId) {
        if let Some(served) = guard(&self.nodes).remove(&vault) {
            stop(served.node);
        }
    }

    /// On lock: stop every endpoint, drop pairings in progress.
    pub fn reset(&self) {
        for (_, served) in guard(&self.nodes).drain() {
            stop(served.node);
        }
        if let Some(state) = guard(&self.joining).cancel() {
            std::thread::spawn(move || drop(state));
        }
    }
}

/// Shuts `node` down once nobody else holds it, off any async runtime.
fn stop(node: Arc<Node>) {
    std::thread::spawn(move || {
        let mut node = node;
        loop {
            match Arc::try_unwrap(node) {
                Ok(owned) => return owned.shutdown(),
                Err(shared) => node = shared,
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    });
}
