//! Read one verified revision at a time. Nothing collected by a read escapes
//! until the snapshot and the session's previous observation agree.

use rs_pass_crypto::signature_v2::Signature;
use rs_pass_model::{Hlc, IndexTier, Item};
use rs_pass_sync_proto::{
    ItemState, Stamp, sealed_record,
    v2::{MAX_RECORD, SignedRevision, VerifiedRevision},
};
use rusqlite::Connection;
use sha2::{Digest, Sha256};

use super::{Keys, LocalVaultV2};
use crate::record::{Author, seal_record};
use crate::{Error, Result, session::now, store::v2};

/// Constant space even for a long history. A new process has no such witness.
#[derive(PartialEq, Eq)]
pub(super) struct Observed {
    newest: Option<Hlc>,
    signatures: [u8; 32],
    appended: Option<Signature>,
}

impl Default for Observed {
    fn default() -> Self {
        Self {
            newest: None,
            signatures: Sha256::digest([]).into(),
            appended: None,
        }
    }
}

impl Observed {
    pub(super) fn clock(&self) -> Hlc {
        self.newest.unwrap_or_default()
    }

    pub(super) fn include(&mut self, revision: &VerifiedRevision) {
        // A write follows a complete scan. Its row may sort anywhere in the
        // next scan, so remember this one signature separately until then.
        self.newest = Some(revision.record().hlc);
        self.appended = Some(revision.signature().clone());
    }
}

impl LocalVaultV2 {
    pub(super) fn scan(
        &self,
        conn: &Connection,
        mut visit: impl FnMut(&VerifiedRevision, bool) -> Result<()>,
    ) -> Result<Observed> {
        let known = self.observed.borrow();
        let mut appended = known.appended.as_ref();
        let mut prefix = Sha256::new();
        let mut full = Sha256::new();
        let mut newest = None;
        let mut previous = None;
        v2::revisions(conn, &self.id, &self.keys.author, None, |revision| {
            let r = revision.record();
            // The first row of each group must be the newest signed version.
            let position = (r.id, r.hlc);
            if previous.is_some_and(|p| p <= position) {
                return Err(Error::Integrity(r.id));
            }
            let latest = previous.is_none_or(|(id, _)| id != r.id);
            previous = Some(position);
            // Each verified signature has fixed length. Reconstruct the prior
            // scan in the same item/clock order, excluding later appends.
            let signature = revision.signature();
            if known.newest == Some(r.hlc) && appended == Some(signature) {
                appended = None;
            } else if known.newest.is_some_and(|clock| r.hlc <= clock) {
                prefix.update(signature.as_bytes());
            }
            full.update(signature.as_bytes());
            newest = newest.max(Some(r.hlc));
            visit(&revision, latest)
        })?;
        if newest < known.newest {
            return Err(Error::Rollback {
                stored: known.clock(),
                found: newest.unwrap_or_default(),
            });
        }
        if appended.is_some() || <[u8; 32]>::from(prefix.finalize()) != known.signatures {
            return Err(Error::Format);
        }
        Ok(Observed {
            newest,
            signatures: full.finalize().into(),
            appended: None,
        })
    }
}

impl Keys {
    pub(super) fn tier(&self, revision: &VerifiedRevision) -> Result<IndexTier> {
        let r = revision.record();
        sealed_record::open_index(r, std::iter::once((&self.vault, &self.index)))
            .map_err(|_| Error::Integrity(r.id))
    }

    pub(super) fn state(&self, revision: &VerifiedRevision) -> Result<ItemState> {
        let r = revision.record();
        if r.deleted {
            return Err(Error::NotFound(r.id));
        }
        let tier = self.tier(revision)?;
        let state =
            sealed_record::open_state(r, &tier, std::iter::once(&self.vault)).map_err(|error| {
                match error {
                    rs_pass_sync_proto::Error::NewerFormat(_) => Error::NewerFormat,
                    _ => Error::Integrity(r.id),
                }
            })?;
        if state.stamp().hlc > r.hlc || state.item.index_tier() != tier {
            return Err(Error::Integrity(r.id));
        }
        Ok(state)
    }

    pub(super) fn edit(
        &self,
        mut item: Item,
        current: Option<ItemState>,
        clock: Hlc,
        epoch: u32,
    ) -> Result<VerifiedRevision> {
        let scope = self.author.scope();
        let device = self.author.device_id();
        item.vault_id = scope.vault_id();
        item.modified = now();
        item.assign_custom_ids();
        let hlc = clock.tick(u64::try_from(item.modified.0).map_err(|_| Error::Format)?);
        let stamp = Stamp { hlc, device };
        let state = if let Some(state) = current {
            item.attachments.clone_from(&state.item.attachments);
            item.created = state.item.created;
            item.deleted_at = state.item.deleted_at;
            item.record_password_change(&state.item);
            state.touch(item, stamp)?
        } else {
            item.deleted_at = None;
            ItemState::new(item, stamp)
        };
        let size = minicbor::len(&state);
        if size > MAX_RECORD {
            return Err(Error::TooLarge(size));
        }
        let author = Author {
            vault: scope.vault_id(),
            device,
        };
        let record = seal_record(&self.vault, &self.index, author, hlc, &state)?;
        let signed = SignedRevision::sign(scope, epoch, &self.author, &self.signer, record)?;
        Ok(signed.verify(scope, epoch, &self.author)?)
    }
}
