//! Bounded, encrypted history of human actions on this device.

use minicbor::{Decode, Encode};
use rs_pass_model::{DeviceId, ItemId, Timestamp};

pub(crate) mod shared;
use rusqlite::{Transaction, TransactionBehavior};

use crate::{Error, Result, Vault};

const NAME: &str = "human.activity.v1";
const LIMIT: usize = 200;

/// Human action. No credentials, display text or user-supplied inputs are stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode)]
#[cbor(index_only)]
pub enum ActivityAction {
    #[n(0)]
    Created,
    #[n(1)]
    Edited,
    #[n(2)]
    Trashed,
    #[n(3)]
    Restored,
    #[n(4)]
    Deleted,
    #[n(5)]
    Read,
    #[n(6)]
    Copied,
    #[n(7)]
    Filled,
}

impl ActivityAction {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Edited => "edited",
            Self::Trashed => "trashed",
            Self::Restored => "restored",
            Self::Deleted => "deleted",
            Self::Read => "read",
            Self::Copied => "copied",
            Self::Filled => "filled",
        }
    }
}

/// Where the human used the vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode)]
#[cbor(index_only)]
pub enum ActivitySource {
    #[n(0)]
    App,
    #[n(1)]
    Cli,
    #[n(2)]
    Browser,
    #[n(3)]
    MobileAutofill,
}

impl ActivitySource {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::App => "app",
            Self::Cli => "cli",
            Self::Browser => "browser",
            Self::MobileAutofill => "mobile_autofill",
        }
    }
}

/// One local human action, newest entries first when read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode)]
#[cbor(array)]
pub struct ActivityEntry {
    #[n(0)]
    pub at: Timestamp,
    #[n(1)]
    pub item: ItemId,
    #[n(2)]
    pub action: ActivityAction,
    #[n(3)]
    pub source: ActivitySource,
}

/// An activity row and its client-verified reporting identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivityRow {
    pub event: ActivityEntry,
    pub device: DeviceId,
    /// Safety number of the current member for a shared vault.
    pub member: Option<String>,
}

impl std::ops::Deref for ActivityRow {
    type Target = ActivityEntry;

    fn deref(&self) -> &Self::Target {
        &self.event
    }
}

impl Vault {
    /// Latest certified human actions received for this vault. Reading requires an active owner role.
    ///
    /// # Errors
    /// Access, storage or crypto errors.
    pub fn human_activity(&self) -> Result<Vec<ActivityRow>> {
        self.check_travel()?;
        self.require_owner()?;
        let roster = self.roster()?;
        let me = roster
            .as_ref()
            .and_then(|r| r.active(&self.header.user_id()))
            .map(|m| m.key.safety_number());
        let mut rows = self
            .read_activity()?
            .into_iter()
            .map(|event| ActivityRow {
                event,
                device: self.author.device,
                member: me.clone(),
            })
            .collect::<Vec<_>>();
        if let Some(roster) = &roster {
            rows.extend(self.shared_activity(roster)?);
        }
        rows.sort_by_key(|r| (std::cmp::Reverse(r.event.at.0), r.device));
        rows.truncate(LIMIT);
        Ok(rows)
    }

    /// Record a completed human action. This local history is best effort so a storage
    /// failure cannot change the outcome of an already completed action.
    pub fn record_activity(&self, action: ActivityAction, source: ActivitySource, item: ItemId) {
        if self.append_activity(action, source, item).is_err() {
            tracing::warn!(
                code = "RSP-ACTIVITY-WRITE",
                "human activity entry not recorded"
            );
        }
    }

    fn read_activity(&self) -> Result<Vec<ActivityEntry>> {
        self.local_get(NAME)?.map_or_else(
            || Ok(Vec::new()),
            |bytes| minicbor::decode(&bytes).map_err(|_| Error::Format),
        )
    }

    fn append_activity(
        &self,
        action: ActivityAction,
        source: ActivitySource,
        item: ItemId,
    ) -> Result<()> {
        self.check_travel()?;
        let tx = Transaction::new_unchecked(self.store.conn(), TransactionBehavior::Immediate)?;
        let mut entries = self.read_activity()?;
        entries.insert(
            0,
            ActivityEntry {
                at: crate::session::now(),
                item,
                action,
                source,
            },
        );
        entries.truncate(LIMIT);
        let bytes = minicbor::to_vec(&entries).map_err(|_| Error::Format)?;
        self.store_local(NAME, &bytes)?;
        crate::store::set_meta(&tx, shared::DIRTY, &true)?;
        tx.commit()?;
        Ok(())
    }
}
