//! Shared vaults: membership log, roles, member key rotation (`docs/tech/sharing.md`
//! § Membership).

use rs_pass_crypto::VerifyingKey;
use rs_pass_model::{DeviceId, VaultId};
use rs_pass_sync_proto::membership::{
    Bound, Entry, MemberKey, Membership, Op, Role, Roster, UserId,
};
use rs_pass_sync_proto::{Authority, DeviceCert};

mod author;
mod cache;
pub(crate) mod operation_log;
pub(crate) use cache::MemberCache;

use crate::session::now;
use crate::store::{Store, membership_entries, put_entry, set_meta};
use crate::{Error, Result, Vault};

/// Creator's key at genesis; present once the vault has a membership log.
pub(crate) const ANCHOR: &str = "membership.anchor";

/// Local-only marker keyed by the exact record signature, independent of row renumbering.
pub(crate) const DRAFT_PREFIX: &str = "sync.draft.";

/// Entry of [`Vault::members`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberInfo {
    pub key: MemberKey,
    pub role: Role,
    pub removed: bool,
    /// This account.
    pub me: bool,
}

/// Folded membership of the vault in `store`, if it has a log.
pub(crate) fn load_roster(store: &Store, vault_id: VaultId) -> Result<Option<Roster>> {
    let Some(anchor) = store.meta::<Vec<u8>>(ANCHOR)? else {
        return Ok(None);
    };
    let anchor: [u8; 32] = anchor.try_into().map_err(|_| Error::Format)?;
    let anchor = VerifyingKey::from_bytes(&anchor)?;
    Ok(Some(load_membership(store)?.fold(vault_id, &anchor)))
}

fn load_membership(store: &Store) -> Result<Membership> {
    let mut set = Membership::default();
    for (cbor, _) in membership_entries(store.conn())? {
        if let Ok(entry) = Entry::from_cbor(&cbor) {
            set.insert(entry)?;
        }
    }
    Ok(set)
}

/// Known devices of `user` (from their certificates).
pub(crate) fn devices_of(store: &Store, roster: &Roster, user: &UserId) -> Result<Vec<DeviceId>> {
    Ok(store
        .devices()?
        .into_iter()
        .filter_map(|row| DeviceCert::from_cbor(&row.cert).ok())
        .filter(|c| &c.user_id.unwrap_or(roster.genesis_user) == user)
        .map(|c| c.device_id)
        .collect())
}

impl Vault {
    pub(crate) fn membership(&self) -> Result<Membership> {
        load_membership(&self.store)
    }

    /// Run `f` with what certifies devices here: the membership, or this user's key.
    pub(crate) fn with_authority<T>(&self, f: impl FnOnce(&dyn Authority) -> T) -> Result<T> {
        Ok(match self.roster()? {
            Some(roster) => f(&roster),
            None => f(self.user.signing()),
        })
    }

    /// This account's member key (`rsmk1-…`, safety number), to hand to an owner.
    #[must_use]
    pub fn member_key(&self) -> MemberKey {
        MemberKey {
            user_id: self.header.user_id(),
            public: self.user.clone(),
        }
    }

    /// Members of a shared vault; just this account for a vault never shared.
    ///
    /// # Errors
    /// Storage errors.
    pub fn members(&self) -> Result<Vec<MemberInfo>> {
        let me = self.header.user_id();
        let Some(roster) = self.roster()? else {
            return Ok(vec![MemberInfo {
                key: self.member_key(),
                role: Role::Owner,
                removed: false,
                me: true,
            }]);
        };
        Ok(roster
            .members
            .into_values()
            .map(|m| MemberInfo {
                me: m.key.user_id == me,
                key: m.key,
                role: m.role,
                removed: m.removed,
            })
            .collect())
    }

    /// Own role, if a current member (`Owner` for a vault never shared).
    pub(crate) fn my_role(&self) -> Result<Option<Role>> {
        Ok(match self.roster()? {
            None => Some(Role::Owner),
            Some(r) => r.active(&self.header.user_id()).map(|m| m.role),
        })
    }

    /// Invite `member` (key checked out of band by safety number) with `role`; rotates the
    /// vault keys so the member gets them. Published on the next sync.
    ///
    /// # Errors
    /// [`Error::NotOwner`]; storage and crypto errors.
    pub fn share(&mut self, member: MemberKey, role: Role) -> Result<()> {
        operation_log::run("share", || {
            self.rotate_after(|vault| {
                vault.start_membership()?;
                vault.require_owner()?;
                vault.bound_frozen(&member)?;
                vault.sign_entry(Op::Add(member, role))
            })
        })
    }

    /// Before re-admitting a member frozen by concurrent successions under a new key: bound
    /// the devices of its old key at what this device merged (their logs stay readable up
    /// to there; a Remove would bound them too, but the creator cannot be removed).
    fn bound_frozen(&mut self, member: &MemberKey) -> Result<()> {
        let Some(roster) = self.roster()? else {
            return Ok(());
        };
        let Some(old) = roster.member(&member.user_id) else {
            return Ok(());
        };
        if !old.removed || old.key.public == member.public {
            return Ok(());
        }
        let role = old.role;
        let bounds = self.bounds_for(&member.user_id)?;
        self.sign_entry(Op::SetRole {
            user_id: member.user_id,
            role,
            bounds,
        })
    }

    /// Change a member's role; demoting below editor bounds their devices' records.
    ///
    /// # Errors
    /// [`Error::NotOwner`], [`Error::NotMember`] for an unknown user.
    pub fn set_member_role(&mut self, user_id: UserId, role: Role) -> Result<()> {
        operation_log::run("set_member_role", || {
            self.batch(|vault| {
                vault.require_owner()?;
                let bounds = if role.writes() {
                    Vec::new()
                } else {
                    vault.bounds_for(&user_id)?
                };
                vault.sign_entry(Op::SetRole {
                    user_id,
                    role,
                    bounds,
                })
            })
        })
    }

    /// Remove a member: their devices' later changes are refused and the vault keys rotate to
    /// the remaining members, so new and edited items are unreadable to them. They keep what
    /// already synced.
    ///
    /// # Errors
    /// [`Error::NotOwner`], [`Error::NotMember`] for an unknown user.
    pub fn remove_member(&mut self, user_id: UserId) -> Result<()> {
        operation_log::run("remove_member", || {
            self.rotate_after(|vault| {
                vault.require_owner()?;
                let bounds = vault.bounds_for(&user_id)?;
                vault.sign_entry(Op::Remove { user_id, bounds })
            })
        })
    }

    /// This account created the vault, so it can't [`Self::leave`] it.
    ///
    /// # Errors
    /// Reading the roster.
    pub fn created_by_me(&self) -> Result<bool> {
        Ok(self
            .roster()?
            .is_some_and(|r| r.genesis_user == self.header.user_id()))
    }

    /// Leave a shared vault: owners rotate the keys on their next sync. The local copy stays
    /// until [`Self::delete_local`].
    /// Sync first: other members accept nothing this device writes after the leave.
    ///
    /// # Errors
    /// [`Error::NotMember`] if not shared or already removed; the creator cannot leave.
    pub fn leave(&mut self) -> Result<()> {
        operation_log::run("leave", || {
            let next = self.batch(|vault| {
                vault.check_session_header()?;
                let me = vault.header.user_id();
                let mut roster = vault.roster()?.ok_or(Error::NotMember)?;
                if roster.genesis_user == me || roster.active(&me).is_none() {
                    return Err(Error::NotMember);
                }
                let member = roster.members.get_mut(&me).ok_or(Error::NotMember)?;
                if member.key.public != vault.user {
                    return Err(Error::Rekeyed);
                }
                member.removed = true;
                let next = roster
                    .frame_bound(&vault.own_cert()?)
                    .map(|_| vault.stage_author())
                    .transpose()?;
                let device_id = next
                    .as_ref()
                    .map_or(vault.author.device, |(h, _)| h.device_id);
                let bound = vault.leave_bound(&roster, device_id)?;
                vault.sign_entry(Op::Remove {
                    user_id: me,
                    bounds: vec![bound],
                })?;
                Ok(next)
            })?;
            if let Some(next) = next {
                self.install_author(next);
            }
            Ok(())
        })
    }

    pub(crate) fn require_owner(&self) -> Result<()> {
        self.check_session_header()?;
        match self.my_role()? {
            Some(Role::Owner) => self.writer_roster().map(drop),
            Some(_) => Err(Error::NotOwner),
            None => Err(Error::NotMember),
        }
    }

    /// Bounds at what this device merged from each of `user`'s devices.
    fn bounds_for(&self, user: &UserId) -> Result<Vec<Bound>> {
        let roster = self.roster()?.ok_or(Error::NotMember)?;
        roster.member(user).ok_or(Error::NotMember)?;
        devices_of(&self.store, &roster, user)?
            .into_iter()
            .map(|device_id| {
                let accepted_until = self
                    .cursor(&crate::sync::cursor_key(device_id))?
                    .map_or(0, |c| c.seq);
                // A pull cursor can also cover refused frames from an earlier demotion.
                let accepted_until = roster
                    .bound(device_id)
                    .map_or(accepted_until, |limit| limit.min(accepted_until));
                Ok(Bound {
                    device_id,
                    accepted_until,
                })
            })
            .collect()
    }

    /// First membership entries of a vault that was never shared: genesis by this account
    /// and the current epoch for it.
    pub(crate) fn start_membership(&mut self) -> Result<()> {
        if self.store.meta::<Vec<u8>>(ANCHOR)?.is_some() {
            return Ok(());
        }
        let me = self.member_key();
        let anchor = me.public.signing().to_bytes();
        let genesis = Entry::sign(
            self.keys.user.signing_key(),
            self.id(),
            Vec::new(),
            me.user_id,
            Op::Genesis(me.clone()),
            now(),
        )?;
        let epoch = self
            .header
            .key_epoch(&self.keys, &[(me.user_id, &me.public)])?;
        let rotate = Entry::sign(
            self.keys.user.signing_key(),
            self.id(),
            vec![genesis.hash()?],
            me.user_id,
            Op::Rotate(epoch),
            now(),
        )?;
        let tx = self.store.transaction()?;
        for e in [&genesis, &rotate] {
            put_entry(&tx, &e.hash()?, &e.to_cbor()?, false)?;
        }
        set_meta(&tx, ANCHOR, &anchor.as_slice())?;
        Ok(tx.commit()?)
    }

    /// Sign `op` on top of the current heads; pushed with the next sync.
    pub(crate) fn sign_entry(&mut self, op: Op) -> Result<()> {
        self.sign_entry_hash(op).map(drop)
    }

    /// [`Self::sign_entry`], returning the entry's hash.
    pub(crate) fn sign_entry_hash(&mut self, op: Op) -> Result<[u8; 32]> {
        let entry = Entry::sign(
            self.keys.user.signing_key(),
            self.id(),
            self.membership()?.heads(),
            self.header.user_id(),
            op,
            now(),
        )?;
        let hash = entry.hash()?;
        put_entry(self.store.conn(), &hash, &entry.to_cbor()?, false)?;
        Ok(hash)
    }

    /// New epoch wrapped to every current member. Items are not re-sealed: new and edited
    /// items use the new epoch (`docs/tech/sharing.md` § Removing a member).
    pub(crate) fn rotate_for_members(&mut self) -> Result<()> {
        self.rotate_after(|v| v.roster()?.ok_or(Error::NotMember).map(drop))
    }

    pub(crate) fn rotate_after(
        &mut self,
        stage: impl FnOnce(&mut Self) -> Result<()>,
    ) -> Result<()> {
        self.commit_epoch(|vault, header, keys| {
            stage(vault)?;
            header.rotate(keys)?;
            let Some(roster) = vault.roster()? else {
                return Ok(None);
            };
            vault.require_owner()?;
            let members: Vec<_> = roster
                .members
                .values()
                .filter(|m| !m.removed)
                .map(|m| (m.key.user_id, &m.key.public))
                .collect();
            header.key_epoch(keys, &members).map(Some)
        })
    }

    /// Store entries received from the join file or a log. Returns whether any was new.
    pub(crate) fn absorb_entries<'a>(
        &mut self,
        entries: impl IntoIterator<Item = &'a Entry>,
    ) -> Result<bool> {
        let mut changed = false;
        let mut count = crate::store::membership_entries(self.store.conn())?.len();
        for e in entries.into_iter().filter(|e| e.vault_id == self.id()) {
            let added = put_entry(self.store.conn(), &e.hash()?, &e.to_cbor()?, true)?;
            count += usize::from(added);
            if count > rs_pass_sync_proto::membership::MAX_ENTRIES {
                // Folding is superlinear: refuse to grow without bound (`sharing.md` § Fold).
                return Err(Error::Format);
            }
            changed |= added;
        }
        Ok(changed)
    }

    /// Follow the membership: newest key epoch, conflict and removal checks.
    pub(crate) fn adopt_roster(&mut self) -> Result<()> {
        let Some(roster) = self.roster()? else {
            return Ok(());
        };
        if roster.epoch_conflict {
            return Err(Error::KeyEpochConflict);
        }
        let Some(me) = roster.active(&self.header.user_id()) else {
            return Err(Error::NotMember);
        };
        if me.key.public != self.user {
            return Err(Error::Rekeyed);
        }
        if let Some(epoch) = &roster.keys
            && epoch.epoch > self.header.epoch()
        {
            self.commit_epoch(|_, header, keys| {
                header.adopt_epoch(epoch, keys)?;
                Ok(None)
            })?;
        }
        // Someone left (or was removed elsewhere) while the keys still reach them: the creator,
        // always a member, rotates, so only one device does.
        let stale = !roster.rekeyed.is_empty()
            || roster
                .keys
                .as_ref()
                .is_some_and(|k| k.wraps.iter().any(|w| roster.active(&w.user_id).is_none()));
        if stale && roster.genesis_user == self.header.user_id() {
            self.rotate_for_members()?;
        }
        self.follow_role(&roster, me.role)
    }

    /// Viewers and removed members do not write.
    ///
    /// # Errors
    /// The vault is read-only, membership was removed, or its state is unavailable.
    pub fn check_writable(&self) -> Result<()> {
        self.check_travel()?;
        self.check_session_header()?;
        if self.archived_to()?.is_some() {
            return Err(Error::ReadOnly);
        }
        if let Some(roster) = self.writer_roster()?
            && (roster.bound(self.author.device).is_some() || self.private_author()?)
        {
            return Err(Error::ReadOnly);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use rs_pass_crypto::{Purpose, UserKeyset};
    use rs_pass_model::{Item, ItemId, ItemKind, Note, SecretText};
    use rs_pass_sync_proto::membership::{Entry, EntryHash, succession_message};
    use secrecy::SecretString;

    use super::*;
    use crate::Scope;

    const BOB: UserId = [2; 16];

    fn key(user_id: UserId, keys: &UserKeyset) -> Result<MemberKey> {
        Ok(MemberKey {
            user_id,
            public: keys.public_key()?,
        })
    }

    fn succession(
        vault: VaultId,
        parents: Vec<EntryHash>,
        user: UserId,
        old: &UserKeyset,
        new: &UserKeyset,
    ) -> Result<Entry> {
        let message = succession_message(
            vault,
            &user,
            &old.signing_key().verifying_key(),
            &new.signing_key().verifying_key(),
        );
        let op = Op::Succession {
            key: key(user, new)?,
            accepted: new.signing_key().sign(Purpose::Succession, &message),
            bounds: Vec::new(),
        };
        Ok(Entry::sign(
            old.signing_key(),
            vault,
            parents,
            user,
            op,
            now(),
        )?)
    }

    /// Two concurrent successions of `user` (old keys `old`) from the current heads.
    fn freeze(vault: &mut Vault, user: UserId, old: &UserKeyset) -> Result<()> {
        let heads = vault.membership()?.heads();
        let (real, stolen) = (UserKeyset::generate()?, UserKeyset::generate()?);
        let conflict = [
            succession(vault.id(), heads.clone(), user, old, &real)?,
            succession(vault.id(), heads, user, old, &stolen)?,
        ];
        vault.absorb_entries(&conflict)?;
        Ok(())
    }

    fn note(vault: VaultId) -> Item {
        Item {
            id: ItemId::new_random(),
            vault_id: vault,
            title: "note".into(),
            tags: Vec::new(),
            favorite: false,
            notes: None,
            custom: Vec::new(),
            created: now(),
            modified: now(),
            deleted_at: None,
            attachments: rs_pass_model::Attachments::default(),
            kind: ItemKind::Note(Note {
                body: SecretText::from("body".to_owned()),
            }),
        }
    }

    fn temp() -> Result<tempfile::TempDir> {
        tempfile::tempdir().map_err(|e| Error::KeyStore(e.to_string()))
    }

    #[test]
    fn owner_re_shares_a_member_frozen_by_concurrent_successions() -> Result<()> {
        let dir = temp()?;
        let path = dir.path().join("v.rspass");
        let (mut vault, _) = Vault::create_for_tests(&path, &SecretString::from("pw"))?;
        let bob = UserKeyset::generate()?;
        vault.share(key(BOB, &bob)?, Role::Editor)?;
        freeze(&mut vault, BOB, &bob)?;
        assert!(
            vault
                .roster()?
                .ok_or(Error::NotMember)?
                .active(&BOB)
                .is_none()
        );

        let real = UserKeyset::generate()?;
        vault.share(key(BOB, &real)?, Role::Editor)?;
        let roster = vault.roster()?.ok_or(Error::NotMember)?;
        assert_eq!(
            roster.active(&BOB).map(|m| m.key.clone()),
            Some(key(BOB, &real)?)
        );
        assert_eq!(roster.invalid.len(), 2, "only the conflicting successions");
        let keys = roster.keys.as_ref().ok_or(Error::NotMember)?;
        assert!(
            keys.wrap_for(&BOB).is_some(),
            "the new epoch reaches the real key"
        );
        Ok(())
    }

    #[test]
    fn auto_purge_skips_a_vault_this_member_may_not_write() -> Result<()> {
        let dir = temp()?;
        let (mut vault, _) =
            Vault::create_for_tests(&dir.path().join("v.rspass"), &SecretString::from("pw"))?;
        let item = note(vault.id());
        let id = item.id;
        vault.put(item)?;
        vault.trash(id)?;
        vault.share(key(BOB, &UserKeyset::generate()?)?, Role::Editor)?;
        let me = vault.header.user_id();
        let own = UserKeyset::from_seeds(&vault.keys.user.to_seeds())?;
        freeze(&mut vault, me, &own)?;
        assert_eq!(vault.purge_expired(rs_pass_model::Timestamp(i64::MAX))?, 0);
        assert!(vault.get(id)?.deleted_at.is_some(), "still in trash");
        Ok(())
    }

    #[test]
    fn a_frozen_sole_owner_recreates_the_vault() -> Result<()> {
        let dir = temp()?;
        let path = dir.path().join("v.rspass");
        let pw = SecretString::from("pw");
        let (mut vault, kit) = Vault::create_for_tests(&path, &pw)?;
        let kek = Vault::unlock_key(&path, &pw, &kit.secret_key)?;
        vault.put(note(vault.id()))?;
        let bob = UserKeyset::generate()?;
        vault.share(key(BOB, &bob)?, Role::Editor)?;
        let me = vault.header.user_id();
        let own = UserKeyset::from_seeds(&vault.keys.user.to_seeds())?;
        freeze(&mut vault, me, &own)?;
        assert!(matches!(vault.put(note(vault.id())), Err(Error::NotMember)));

        let new = vault.recreate(&kek, dir.path())?;
        assert_eq!(new.items, 1);
        assert_eq!(new.members, vec![(key(BOB, &bob)?, Role::Editor)]);
        assert_eq!(new.vault.list(Scope::All)?.len(), 1);
        let roster = new.vault.roster()?.ok_or(Error::NotMember)?;
        assert_eq!(roster.active(&BOB).map(|m| m.role), Some(Role::Editor));
        assert_eq!(vault.archived_to()?, Some(new.vault.id()));
        assert!(matches!(vault.put(note(vault.id())), Err(Error::ReadOnly)));
        assert!(matches!(
            vault.recreate(&kek, dir.path()),
            Err(Error::ReadOnly)
        ));
        Ok(())
    }
}
