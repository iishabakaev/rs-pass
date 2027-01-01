//! Who may log in and push to a vault: the creator key, or the roster folded from the stored
//! join file's membership entries (`docs/tech/sharing.md` § Server ACL).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use anyhow::Context as _;
use rs_pass_crypto::VerifyingKey;
use rs_pass_model::{DeviceId, VaultId};
use rs_pass_sync_proto::membership::{Member, Membership, Op, Role, Roster, UserId};
use rs_pass_sync_proto::{Authority, DeviceCert, DeviceRevocation, JoinInfo, Result};

/// Entries per join file; the fold is quadratic in them.
pub(crate) const MAX_ENTRIES: usize = 1024;

/// Genesis keys a create tries as anchor, each a full fold. A valid file names one; a rogue
/// member may have planted a few more. Unbounded, a request of self-signed geneses costs
/// one fold per genesis.
const MAX_ANCHOR_TRIES: usize = 4;

/// Anchor of a new vault: a self-signed genesis of `creator_id` whose fold makes `creator` its
/// current key. Tries the genesis of `creator` first, then at most [`MAX_ANCHOR_TRIES`]
/// distinct keys in all.
pub(crate) fn create_anchor(
    set: &Membership,
    vault: VaultId,
    creator_id: &UserId,
    creator: &VerifyingKey,
) -> Option<VerifyingKey> {
    anchor_candidates(set, vault, creator_id, creator)
        .into_iter()
        .find(|anchor| {
            set.fold(vault, anchor)
                .active(creator_id)
                .is_some_and(|m| m.key.public.signing() == creator)
        })
}

/// Keys of valid self-signed geneses of `creator_id`, `creator` first; one fold each.
fn anchor_candidates(
    set: &Membership,
    vault: VaultId,
    creator_id: &UserId,
    creator: &VerifyingKey,
) -> Vec<VerifyingKey> {
    let mut keys: Vec<VerifyingKey> = set
        .entries()
        .filter_map(|e| match &e.op {
            Op::Genesis(key)
                if e.vault_id == vault
                    && &key.user_id == creator_id
                    && e.verify(key.public.signing()).is_ok() =>
            {
                Some(*key.public.signing())
            }
            _ => None,
        })
        .collect();
    keys.sort_by_key(|k| (k != creator, k.to_bytes()));
    keys.dedup();
    keys.truncate(MAX_ANCHOR_TRIES);
    keys
}

/// Authority of one vault.
#[derive(Debug)]
pub(crate) enum VaultAuthority {
    /// No membership entries: the creator's user key, as before sharing.
    Key(VerifyingKey),
    Roster(Box<Roster>),
}

/// Entry set of a join file.
pub(crate) fn membership(join: &JoinInfo) -> anyhow::Result<Membership> {
    Membership::from_entries(join.entries.iter().cloned()).context("membership entries")
}

impl VaultAuthority {
    pub(crate) fn member_identity(
        &self,
        creator: UserId,
        cert: &DeviceCert,
    ) -> Option<(crate::relay_policy::MemberIdentity, bool)> {
        let (user_id, signing, owner) = match self {
            Self::Key(key) => (creator, key, true),
            Self::Roster(roster) => {
                let member = roster.cert_member(cert).filter(|m| !m.removed)?;
                (
                    member.key.user_id,
                    member.key.public.signing(),
                    member.role == Role::Owner,
                )
            }
        };
        cert.verify(signing).ok()?;
        Some((
            crate::relay_policy::MemberIdentity::new(user_id, signing),
            owner,
        ))
    }

    /// From the stored join file and anchor.
    pub(crate) fn new(
        vault: VaultId,
        join: &JoinInfo,
        anchor: Option<[u8; 32]>,
    ) -> anyhow::Result<Self> {
        let Some(anchor) = anchor else {
            return Ok(Self::Key(*join.user_public.signing()));
        };
        let anchor = VerifyingKey::from_bytes(&anchor).context("stored anchor unreadable")?;
        Ok(Self::Roster(Box::new(
            membership(join)?.fold(vault, &anchor),
        )))
    }

    fn member(&self, cert: &DeviceCert) -> Option<&Member> {
        match self {
            Self::Key(_) => None,
            Self::Roster(r) => r.member(&cert.user_id.unwrap_or(r.genesis_user)),
        }
    }

    /// The certificate names a member removed from the vault.
    pub(crate) fn removed(&self, cert: &DeviceCert) -> bool {
        self.member(cert).is_some_and(|m| m.removed)
    }

    /// Frames of `device` after this seq are refused.
    pub(crate) fn bound(&self, device: DeviceId) -> Option<u64> {
        match self {
            Self::Key(_) => None,
            Self::Roster(r) => r.bound(device),
        }
    }

    /// Device of a vault owner: an active member with the owner role; without membership
    /// entries, any device of the creator.
    pub(crate) fn is_owner(&self, cert: &DeviceCert) -> bool {
        match self {
            Self::Key(key) => cert.verify(key).is_ok(),
            Self::Roster(r) => r.cert_member(cert).is_some_and(|m| {
                !m.removed && m.role == Role::Owner && cert.verify(m.key.public.signing()).is_ok()
            }),
        }
    }

    /// Current member's device, excluding historical certificates kept for bounded logs.
    pub(crate) fn may_read(&self, cert: &DeviceCert) -> bool {
        match self {
            Self::Key(key) => cert.verify(key).is_ok(),
            Self::Roster(r) => r
                .cert_member(cert)
                .is_some_and(|m| !m.removed && cert.verify(m.key.public.signing()).is_ok()),
        }
    }

    /// Record frames of this device are accepted (owner or editor).
    pub(crate) fn may_write(&self, cert: &DeviceCert) -> bool {
        match self {
            Self::Key(key) => cert.verify(key).is_ok(),
            Self::Roster(r) => r.may_write(cert),
        }
    }

    /// A writer may forward a historical record only within its signed membership bound.
    pub(crate) fn may_forward_at(&self, author: &DeviceCert, seq: u64) -> bool {
        match self {
            Self::Key(key) => author.verify(key).is_ok(),
            Self::Roster(roster) => roster.may_write_at(author, seq),
        }
    }

    pub(crate) fn frame_bound(&self, author: &DeviceCert) -> Option<u64> {
        match self {
            Self::Key(_) => None,
            Self::Roster(roster) => roster.frame_bound(author),
        }
    }
}

impl Authority for VaultAuthority {
    fn certify(&self, cert: &DeviceCert) -> Result<()> {
        match self {
            Self::Key(key) => key.certify(cert),
            Self::Roster(r) => r.certify(cert),
        }
    }

    fn verify_revocation(&self, revocation: &DeviceRevocation) -> Result<()> {
        match self {
            Self::Key(key) => key.verify_revocation(revocation),
            Self::Roster(r) => r.verify_revocation(revocation),
        }
    }
}

/// A recreated vault can have the same id and version on another server instance.
#[derive(Debug, PartialEq, Eq)]
struct Snapshot {
    version: u64,
    digest: [u8; 32],
    anchor: Option<[u8; 32]>,
}

#[derive(Debug)]
struct Cached {
    snapshot: Snapshot,
    authority: OnceLock<Arc<VaultAuthority>>,
}

#[derive(Debug, Default)]
pub(crate) struct AuthorityCache {
    map: Mutex<HashMap<VaultId, Arc<Cached>>>,
}

/// Vaults kept between requests.
const CACHED_VAULTS: usize = 4096;

impl AuthorityCache {
    /// Reserve the destination before folding. A late result belongs to this slot only.
    fn slot(&self, vault: VaultId, snapshot: Snapshot) -> Arc<Cached> {
        let mut map = self
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(hit) = map.get(&vault).filter(|entry| entry.snapshot == snapshot) {
            return Arc::clone(hit);
        }
        if map.len() >= CACHED_VAULTS && !map.contains_key(&vault) {
            // Prefer keeping folds still in flight, up to the existing hard limit.
            map.retain(|_, entry| Arc::strong_count(entry) > 1);
            if map.len() >= CACHED_VAULTS {
                map.clear();
            }
        }
        let entry = Arc::new(Cached {
            snapshot,
            authority: OnceLock::new(),
        });
        map.insert(vault, Arc::clone(&entry));
        entry
    }

    /// Drop the entry of a deleted vault.
    pub(crate) fn forget(&self, vault: VaultId) {
        if let Ok(mut map) = self.map.lock() {
            map.remove(&vault);
        }
    }

    /// Authority of `vault` at join `version`, folding (on a blocking thread) only on a miss.
    pub(crate) async fn get_or_fold(
        &self,
        vault: VaultId,
        version: u64,
        join: JoinInfo,
        anchor: Option<[u8; 32]>,
    ) -> anyhow::Result<Arc<VaultAuthority>> {
        let snapshot = Snapshot {
            version,
            anchor,
            digest: rs_pass_sync_proto::admin::AdminChange::base_digest(&join)?,
        };
        let entry = self.slot(vault, snapshot);
        if let Some(hit) = entry.authority.get() {
            return Ok(Arc::clone(hit));
        }
        let authority =
            tokio::task::spawn_blocking(move || VaultAuthority::new(vault, &join, anchor))
                .await
                .map_err(anyhow::Error::from)??;
        self.finish(vault, &entry, authority)
    }

    fn finish(
        &self,
        vault: VaultId,
        entry: &Arc<Cached>,
        authority: VaultAuthority,
    ) -> anyhow::Result<Arc<VaultAuthority>> {
        let map = self
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        anyhow::ensure!(
            map.get(&vault).is_some_and(|slot| Arc::ptr_eq(slot, entry)),
            "vault authority changed during fold"
        );
        Ok(Arc::clone(
            entry.authority.get_or_init(|| Arc::new(authority)),
        ))
    }
}

#[cfg(test)]
mod cache_tests {
    use std::sync::Arc;

    use rs_pass_crypto::{KdfParams, Salt, UserKeyset};

    use super::*;

    fn join() -> anyhow::Result<JoinInfo> {
        Ok(JoinInfo {
            user_id: [1; 16],
            salt: Salt::generate()?,
            kdf: KdfParams::V1,
            wrapped_keyset: vec![1],
            user_public: UserKeyset::generate()?.public_key()?,
            wrapped_vault_key: vec![2],
            wrapped_index_key: vec![3],
            revocations: Vec::new(),
            epoch: 1,
            retired: Vec::new(),
            entries: Vec::new(),
            signer: None,
            signature: None,
            checkpoint: None,
            checkpoint_acks: Vec::new(),
        })
    }

    #[test]
    fn one_fold_per_join_version() -> anyhow::Result<()> {
        let runtime = tokio::runtime::Builder::new_current_thread().build()?;
        let cache = AuthorityCache::default();
        let vault = VaultId::new_random();
        let (a, b, c) = runtime.block_on(async {
            let join = join()?;
            let a = cache.get_or_fold(vault, 1, join.clone(), None).await?;
            let b = cache.get_or_fold(vault, 1, join.clone(), None).await?;
            let c = cache.get_or_fold(vault, 2, join, None).await?;
            Ok::<_, anyhow::Error>((a, b, c))
        })?;
        assert!(Arc::ptr_eq(&a, &b), "same version: cached");
        assert!(!Arc::ptr_eq(&a, &c), "new join version: folded again");
        Ok(())
    }

    #[tokio::test]
    async fn a_delayed_fold_cannot_replace_a_new_registration_or_anchor() -> anyhow::Result<()> {
        let cache = AuthorityCache::default();
        let vault = VaultId::new_random();
        let old = join()?;
        let stalled = cache.slot(
            vault,
            Snapshot {
                version: 1,
                digest: rs_pass_sync_proto::admin::AdminChange::base_digest(&old)?,
                anchor: None,
            },
        );
        let (resume, wait) = tokio::sync::oneshot::channel();
        let delayed = tokio::task::spawn_blocking(move || {
            let result = VaultAuthority::new(vault, &old, None)?;
            wait.blocking_recv()?;
            Ok::<_, anyhow::Error>((stalled, result))
        });
        cache.forget(vault);
        let new = join()?;
        let current = cache.get_or_fold(vault, 1, new.clone(), None).await?;
        resume.send(()).expect("waiting fold");
        let (stalled, result) = delayed.await??;
        assert!(cache.finish(vault, &stalled, result).is_err());
        let again = cache.get_or_fold(vault, 1, new.clone(), None).await?;
        assert!(Arc::ptr_eq(&current, &again));
        let anchor = Some(new.user_public.signing().to_bytes());
        let anchored = cache.get_or_fold(vault, 1, new, anchor).await?;
        assert!(matches!(anchored.as_ref(), VaultAuthority::Roster(_)));
        Ok(())
    }
}

#[cfg(test)]
mod anchor_tests {
    use rs_pass_crypto::{SigningKey, UserKeyset, UserPublicKey};
    use rs_pass_model::Timestamp;
    use rs_pass_sync_proto::membership::{Entry, MemberKey};

    use super::*;

    /// Self-signed geneses of `user_id`, each under its own key.
    fn geneses(vault: VaultId, user_id: UserId, keys: &[SigningKey]) -> anyhow::Result<Vec<Entry>> {
        let xwing = UserKeyset::generate()?.public_key()?.xwing_bytes();
        (0i64..)
            .zip(keys)
            .map(|(i, key)| {
                let public = UserPublicKey::from_parts(&xwing, &key.verifying_key().to_bytes())?;
                let op = Op::Genesis(MemberKey { user_id, public });
                Ok(Entry::sign(
                    key,
                    vault,
                    Vec::new(),
                    user_id,
                    op,
                    Timestamp(i),
                )?)
            })
            .collect()
    }

    #[test]
    fn create_folds_at_most_max_tries_creator_first() -> anyhow::Result<()> {
        let vault = VaultId::new_random();
        let user_id = [7; 16];
        let keys = (0..4 * MAX_ANCHOR_TRIES)
            .map(|_| SigningKey::generate())
            .collect::<rs_pass_crypto::Result<Vec<_>>>()?;
        let set = Membership::from_entries(geneses(vault, user_id, &keys)?)?;
        let creator = keys.last().map(SigningKey::verifying_key).expect("keys");
        let tried = anchor_candidates(&set, vault, &user_id, &creator);
        assert_eq!(tried.len(), MAX_ANCHOR_TRIES);
        assert_eq!(tried.first(), Some(&creator));
        let stranger = SigningKey::generate()?.verifying_key();
        assert_eq!(
            anchor_candidates(&set, vault, &user_id, &stranger).len(),
            MAX_ANCHOR_TRIES
        );
        let elsewhere = anchor_candidates(&set, VaultId::new_random(), &user_id, &creator);
        assert_eq!(elsewhere, Vec::new());
        Ok(())
    }
}
