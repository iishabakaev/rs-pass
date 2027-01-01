//! Vault membership log: owner-signed entries in a DAG, folded into a [`Roster`]
//! (`docs/tech/sharing.md` § Membership).

mod entry;
mod fold;

use std::collections::{BTreeMap, BTreeSet};

use rs_pass_crypto::VerifyingKey;
use rs_pass_model::{DeviceId, VaultId};

pub use entry::{
    Bound, Entry, EntryHash, KeyEpoch, MemberKey, Op, Role, UserId, Wrap, succession_message,
};
pub use fold::{Member, OwnBound, Roster};

use crate::{DeviceCert, DeviceRevocation, Error, Result};

/// Genesis keys tried per [`Membership::anchor_for`].
const MAX_ANCHOR_CANDIDATES: usize = 4;
/// Entries a client accepts in one vault's log (folding is superlinear).
pub const MAX_ENTRIES: usize = 1024;

/// Set of entries by hash.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Membership {
    entries: BTreeMap<EntryHash, Entry>,
}

impl Membership {
    /// # Errors
    /// [`Error::Format`] only on an encoder bug.
    pub fn from_entries(entries: impl IntoIterator<Item = Entry>) -> Result<Self> {
        let mut out = Self::default();
        for e in entries {
            out.insert(e)?;
        }
        Ok(out)
    }

    /// Returns whether the entry was new.
    ///
    /// # Errors
    /// [`Error::Format`] only on an encoder bug.
    pub fn insert(&mut self, entry: Entry) -> Result<bool> {
        let hash = entry.hash()?;
        Ok(self.entries.insert(hash, entry).is_none())
    }

    pub fn entries(&self) -> impl Iterator<Item = &Entry> {
        self.entries.values()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[must_use]
    pub fn contains(&self, hash: &EntryHash) -> bool {
        self.entries.contains_key(hash)
    }

    /// Entries no other entry names as parent: the parents of the next entry. Only entries
    /// whose ancestors are all here (in their vault): naming one with a missing ancestor would
    /// leave the new entry out of every fold.
    #[must_use]
    pub fn heads(&self) -> Vec<EntryHash> {
        let vaults: BTreeSet<VaultId> = self.entries.values().map(|e| e.vault_id).collect();
        let complete: BTreeSet<EntryHash> = vaults
            .into_iter()
            .flat_map(|v| fold::Graph::new(&self.entries, v).order)
            .collect();
        let named: BTreeSet<&EntryHash> = complete
            .iter()
            .filter_map(|h| self.entries.get(h))
            .flat_map(|e| &e.parents)
            .collect();
        complete
            .iter()
            .filter(|h| !named.contains(h))
            .copied()
            .collect()
    }

    /// Fold for `vault_id`, rooted at the genesis signed by `anchor` (the creator's key at
    /// creation: stored locally, never taken from the transport alone).
    #[must_use]
    pub fn fold(&self, vault_id: VaultId, anchor: &VerifyingKey) -> Roster {
        let graph = fold::Graph::new(&self.entries, vault_id);
        let mut valid: BTreeSet<EntryHash> = graph.order.iter().copied().collect();
        // Validity depends on the valid set (concurrent removals); iterate to a fixpoint.
        for _ in 0..=graph.order.len() {
            let mut next = BTreeSet::new();
            for h in &graph.order {
                let Some(e) = graph.entries.get(h) else {
                    continue;
                };
                let past = |x: &EntryHash| valid.contains(x) && graph.is_ancestor(x, h);
                let before = fold::replay(&graph, anchor, &past);
                if fold::check(&graph, &valid, h, e, &before) {
                    next.insert(*h);
                }
            }
            if next == valid {
                break;
            }
            valid = next;
        }
        let mut roster = fold::replay(&graph, anchor, &|h| valid.contains(h));
        // A current key that a succession replaced: the successions conflicted (a stolen
        // key raced the rekey). Nobody holding it is trusted.
        for m in roster.members.values_mut() {
            if graph.retired(None, m.key.public.signing()) {
                m.removed = true;
            }
        }
        roster.invalid = self
            .entries
            .keys()
            .filter(|h| !valid.contains(*h))
            .copied()
            .collect();
        roster
    }
}

impl Membership {
    /// Trust anchor for a vault first seen through a join file: the genesis key whose fold
    /// makes `creator` (join file fields 0, 4/5) the creator's current key. A forged genesis
    /// cannot match: the join file signature is checked under `creator` too.
    #[must_use]
    pub fn anchor_for(
        &self,
        vault_id: VaultId,
        creator_id: &UserId,
        creator: &VerifyingKey,
    ) -> Option<VerifyingKey> {
        let mut candidates: Vec<VerifyingKey> = Vec::new();
        for e in self.entries.values() {
            if let Op::Genesis(key) = &e.op
                && e.vault_id == vault_id
                && &key.user_id == creator_id
                && !candidates.contains(key.public.signing())
                && e.verify(key.public.signing()).is_ok()
            {
                candidates.push(*key.public.signing());
            }
        }
        // One fold per candidate: a crafted set of geneses must not cost a fold each.
        // The creator's key itself first, then a few others (succession chains).
        candidates.sort_by_key(|k| k != creator);
        candidates
            .into_iter()
            .take(MAX_ANCHOR_CANDIDATES)
            .find(|anchor| {
                self.fold(vault_id, anchor)
                    .active(creator_id)
                    .is_some_and(|m| m.key.public.signing() == creator)
            })
    }
}

/// Who certifies devices and signs revocations: one user key (single-user vault, tests) or a
/// folded [`Roster`].
pub trait Authority {
    /// # Errors
    /// [`Error::Signature`] unless a member that may sync (or a bounded device) certified it.
    fn certify(&self, cert: &DeviceCert) -> Result<()>;

    /// # Errors
    /// [`Error::Signature`] unless signed by a current member.
    fn verify_revocation(&self, revocation: &DeviceRevocation) -> Result<()>;
}

impl Authority for VerifyingKey {
    fn certify(&self, cert: &DeviceCert) -> Result<()> {
        cert.verify(self)
    }

    fn verify_revocation(&self, revocation: &DeviceRevocation) -> Result<()> {
        revocation.verify(self)
    }
}

impl Roster {
    /// Member whose key certified `cert` (by its user id; none = the creator).
    #[must_use]
    pub fn cert_member(&self, cert: &DeviceCert) -> Option<&Member> {
        self.member(&cert.user_id.unwrap_or(self.genesis_user))
    }

    /// Bound an owner set on `device`'s frames (removal, demotion), if any. Bounds members
    /// set on their own devices: [`Self::frame_bound`].
    #[must_use]
    pub fn bound(&self, device: DeviceId) -> Option<u64> {
        self.bounds.get(&device).copied()
    }

    /// Bound a member set on `cert`'s device, if it is that member's device.
    fn own_bound(&self, cert: &DeviceCert) -> Option<crate::membership::OwnBound> {
        let user = cert.user_id.unwrap_or(self.genesis_user);
        self.own_bounds.get(&(user, cert.device_id)).copied()
    }

    /// Frames of `cert`'s device after this seq are refused: the owner's bound, else the
    /// member's own (leave, old key after a rekey).
    #[must_use]
    pub fn frame_bound(&self, cert: &DeviceCert) -> Option<u64> {
        self.bound(cert.device_id)
            .or_else(|| self.own_bound(cert).map(|b| b.accepted_until))
    }

    /// Record frame `seq` of `cert`'s device is accepted: within the device's bound if it has
    /// one (removed member, demotion, old key after a rekey; a member's own bound only if it
    /// wrote when setting it), else its member writes.
    #[must_use]
    pub fn may_write_at(&self, cert: &DeviceCert, seq: u64) -> bool {
        if let Some(until) = self.bound(cert.device_id) {
            return seq <= until;
        }
        match self.own_bound(cert) {
            Some(own) => own.records && seq <= own.accepted_until,
            None => self.may_write(cert),
        }
    }

    /// Records from this device's user are accepted (owner or editor, not removed).
    #[must_use]
    pub fn may_write(&self, cert: &DeviceCert) -> bool {
        self.cert_member(cert).is_some_and(|m| {
            !m.removed && m.role.writes() && cert.verify(m.key.public.signing()).is_ok()
        })
    }
}

impl Authority for Roster {
    fn certify(&self, cert: &DeviceCert) -> Result<()> {
        let member = self.cert_member(cert).ok_or(Error::Signature)?;
        let bounded = self.frame_bound(cert).is_some();
        if cert.verify(member.key.public.signing()).is_ok() && (!member.removed || bounded) {
            return Ok(());
        }
        let old = member.old_keys.iter().any(|k| cert.verify(k).is_ok());
        if old && bounded {
            return Ok(());
        }
        Err(Error::Signature)
    }

    fn verify_revocation(&self, revocation: &DeviceRevocation) -> Result<()> {
        // Old keys too: revocations signed before a rekey stay part of the history; new ones
        // under an old key only arrive through bounded logs or stale join files (ignored).
        self.members
            .values()
            .filter(|m| !m.removed)
            .flat_map(|m| std::iter::once(m.key.public.signing()).chain(&m.old_keys))
            .any(|k| revocation.verify(k).is_ok())
            .then_some(())
            .ok_or(Error::Signature)
    }
}
