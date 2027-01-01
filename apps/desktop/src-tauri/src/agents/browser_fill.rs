//! Bounded, one-use rendezvous between one MCP request and one paired browser connection.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use rs_pass_bridge::{Browser, BrowserFillStatus, BrowserFrame, ErrorCode, SafariFillTicket};
use rs_pass_model::{ItemId, VaultId};

pub(crate) const LIFETIME: Duration = Duration::from_secs(150);
const MAX_PENDING: usize = 16;

#[derive(Clone)]
pub(crate) struct FillRequest {
    pub owner: u64,
    pub generation: u64,
    pub browser: Browser,
    pub item: ItemId,
    pub vault: VaultId,
    pub url: String,
    pub frame: Option<BrowserFrame>,
    pub agent: String,
    pub line: String,
}

struct Pending {
    request: FillRequest,
    expires: Instant,
    claimant: Option<Claimant>,
    result: Sender<BrowserFillStatus>,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) enum Claimant {
    Port(u64),
    Safari { token_hash: String, attempt: ItemId },
}

impl Pending {
    fn uncertain_status(&self) -> BrowserFillStatus {
        if self.claimant.is_some() {
            BrowserFillStatus::Unknown
        } else {
            BrowserFillStatus::NotFilled
        }
    }
}

#[derive(Default)]
pub(crate) struct PendingFills {
    pending: Mutex<BTreeMap<String, Pending>>,
    connections: Mutex<BTreeSet<u64>>,
}

impl std::fmt::Debug for PendingFills {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingFills").finish_non_exhaustive()
    }
}

impl PendingFills {
    pub fn connect(&self, conn: u64) {
        self.connections
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(conn);
    }

    pub fn insert(
        &self,
        request: FillRequest,
    ) -> Result<(String, Receiver<BrowserFillStatus>), ErrorCode> {
        // Same lock order as disconnect: EOF cannot race a late request into the queue.
        let connections = self
            .connections
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !connections.contains(&request.owner) {
            return Err(ErrorCode::Denied);
        }
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        Self::prune(&mut pending);
        if pending.len() >= MAX_PENDING
            || pending.values().any(|p| p.request.owner == request.owner)
        {
            return Err(ErrorCode::Denied);
        }
        let ticket = ItemId::new_random().to_string();
        let (result, receiver) = mpsc::channel();
        pending.insert(
            ticket.clone(),
            Pending {
                request,
                expires: Instant::now() + LIFETIME,
                claimant: None,
                result,
            },
        );
        Ok((ticket, receiver))
    }

    #[cfg(test)]
    pub fn claim(
        &self,
        ticket: &str,
        conn: u64,
        browser: Browser,
        url: &str,
        frame: Option<&BrowserFrame>,
    ) -> Result<FillRequest, ErrorCode> {
        self.claim_as(ticket, conn, browser, url, frame, Claimant::Port(conn))
    }

    pub fn claim_as(
        &self,
        ticket: &str,
        conn: u64,
        browser: Browser,
        url: &str,
        frame: Option<&BrowserFrame>,
        claimant: Claimant,
    ) -> Result<FillRequest, ErrorCode> {
        let connections = self
            .connections
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !connections.contains(&conn) {
            return Err(ErrorCode::Denied);
        }
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        Self::prune(&mut pending);
        let entry = pending.get_mut(ticket).ok_or(ErrorCode::Denied)?;
        if entry.claimant.is_some()
            || entry.request.browser != browser
            || entry.request.url != url
            || entry.request.frame.as_ref() != frame
        {
            return Err(ErrorCode::Denied);
        }
        entry.claimant = Some(claimant);
        Ok(entry.request.clone())
    }

    pub fn safari_tickets(&self, url: &str, generation: u64) -> Vec<SafariFillTicket> {
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        Self::prune(&mut pending);
        pending
            .iter()
            .filter(|(_, p)| {
                p.claimant.is_none()
                    && p.request.browser == Browser::Safari
                    && p.request.generation == generation
                    && p.request.url == url
            })
            .map(|(ticket, p)| SafariFillTicket {
                ticket: ticket.clone(),
                url: p.request.url.clone(),
                frame: p.request.frame.clone(),
                remaining_ms: u64::try_from(
                    p.expires
                        .saturating_duration_since(Instant::now())
                        .as_millis(),
                )
                .unwrap_or_default(),
            })
            .collect()
    }

    /// Checked again under the account lock immediately before reading credentials.
    pub fn valid(&self, ticket: &str, claimant: &Claimant) -> bool {
        let pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        pending
            .get(ticket)
            .is_some_and(|p| p.claimant.as_ref() == Some(claimant) && Instant::now() < p.expires)
    }

    pub fn complete(
        &self,
        ticket: &str,
        conn: u64,
        status: BrowserFillStatus,
    ) -> Result<(), ErrorCode> {
        self.complete_as(ticket, &Claimant::Port(conn), status)
    }

    pub fn complete_as(
        &self,
        ticket: &str,
        claimant: &Claimant,
        status: BrowserFillStatus,
    ) -> Result<(), ErrorCode> {
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        Self::prune(&mut pending);
        if pending
            .get(ticket)
            .is_none_or(|p| p.claimant.as_ref() != Some(claimant))
        {
            return Err(ErrorCode::Denied);
        }
        if let Some(entry) = pending.remove(ticket) {
            let _ = entry.result.send(status);
        }
        Ok(())
    }

    pub fn finish(&self, ticket: &str) -> BrowserFillStatus {
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(ticket)
            .map_or(BrowserFillStatus::Unknown, |p| p.uncertain_status())
    }

    pub fn disconnect(&self, conn: u64) {
        let mut connections = self
            .connections
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        connections.remove(&conn);
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        pending.retain(|_, p| {
            let keep = p.request.owner != conn && p.claimant != Some(Claimant::Port(conn));
            if !keep {
                let _ = p.result.send(p.uncertain_status());
            }
            keep
        });
    }

    fn prune(pending: &mut BTreeMap<String, Pending>) {
        let now = Instant::now();
        pending.retain(|_, p| {
            if now < p.expires {
                return true;
            }
            let _ = p.result.send(p.uncertain_status());
            false
        });
    }
}

#[cfg(test)]
mod tests;
