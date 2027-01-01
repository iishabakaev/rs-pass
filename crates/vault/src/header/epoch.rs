//! Key epochs: rotation on revocation, adoption of a newer epoch from the join file
//! (`docs/tech/crypto.md` § Key wrap, `docs/tech/sync.md` § Revocation).

use rs_pass_crypto::{
    Aad, IndexKey, SymmetricKey, VaultKey, open_vault_key, seal_vault_key, unwrap_key, wrap_key,
};
use rs_pass_model::VaultId;
use rs_pass_sync_proto::membership::{KeyEpoch, UserId, Wrap};
use rs_pass_sync_proto::{JoinInfo, RetiredKeys};

use super::Header;
use crate::record::{RecordKeys, Retired};
use crate::store::set_meta;
use crate::{Error, Result, Vault};

impl Vault {
    /// Stage keys separately so even a failed COMMIT leaves the unlocked copy usable.
    pub(crate) fn commit_epoch(
        &mut self,
        change: impl FnOnce(&mut Self, &mut Header, &mut RecordKeys) -> Result<Option<KeyEpoch>>,
    ) -> Result<()> {
        let (header, keys) = self.batch(|vault| {
            let mut header = Header::read(&vault.store)?;
            if header.device_id != vault.author.device
                || header.epoch != vault.header.epoch
                || header.index_key != vault.header.index_key
            {
                return Err(Error::KeyEpochConflict);
            }
            let mut keys = header.open(&vault.store, &vault.kek)?.keys;
            let rotation = change(vault, &mut header, &mut keys)?;
            header.write_keys(vault.store.conn())?;
            if let Some(epoch) = rotation {
                vault.sign_entry(rs_pass_sync_proto::membership::Op::Rotate(epoch))?;
            }
            Ok((header, keys))
        })?;
        self.header = header;
        self.keys = keys;
        Ok(())
    }
}

pub(crate) fn unwrap_retired(
    current: &VaultKey,
    vault_id: VaultId,
    list: &[RetiredKeys],
) -> Result<Vec<Retired>> {
    let v = vault_id.as_bytes();
    let mut out: Vec<Retired> = list
        .iter()
        .map(|r| {
            Ok(Retired {
                epoch: r.epoch,
                vault: unwrap_key(
                    current,
                    &r.wrapped_vault_key,
                    &Aad::retired_vault_key(v, r.epoch),
                )?,
                index: unwrap_key(
                    current,
                    &r.wrapped_index_key,
                    &Aad::retired_index_key(v, r.epoch),
                )?,
            })
        })
        .collect::<Result<_>>()?;
    out.sort_by_key(|r| core::cmp::Reverse(r.epoch));
    Ok(out)
}

fn wrap_retired(
    current: &VaultKey,
    vault_id: VaultId,
    list: &[Retired],
) -> Result<Vec<RetiredKeys>> {
    let v = vault_id.as_bytes();
    list.iter()
        .map(|r| {
            Ok(RetiredKeys {
                epoch: r.epoch,
                wrapped_vault_key: wrap_key(
                    current,
                    &r.vault,
                    &Aad::retired_vault_key(v, r.epoch),
                )?,
                wrapped_index_key: wrap_key(
                    current,
                    &r.index,
                    &Aad::retired_index_key(v, r.epoch),
                )?,
            })
        })
        .collect()
}

impl Header {
    pub(crate) fn epoch(&self) -> u32 {
        self.epoch
    }

    pub(crate) fn write_keys(&self, conn: &rusqlite::Connection) -> Result<()> {
        set_meta(conn, "vault_key", &self.vault_key)?;
        set_meta(conn, "index_key", &self.index_key)?;
        set_meta(conn, "key_epoch", &self.epoch)?;
        let retired = minicbor::to_vec(&self.retired).map_err(|_| Error::Format)?;
        set_meta(conn, "retired_keys", &retired)
    }

    /// New epoch: fresh vault and index key; the current ones join the retired list, all of
    /// it re-wrapped under the new vault key. `keys` switch to the new epoch.
    pub(crate) fn rotate(&mut self, keys: &mut RecordKeys) -> Result<()> {
        let vault = VaultKey::generate()?;
        let index = IndexKey::generate()?;
        let v = self.vault_id.as_bytes();
        let old_vault = core::mem::replace(&mut keys.vault, vault);
        let old_index = core::mem::replace(&mut keys.index, index);
        keys.retired.insert(
            0,
            Retired {
                epoch: self.epoch,
                vault: old_vault,
                index: old_index,
            },
        );
        self.epoch = self.epoch.checked_add(1).ok_or(Error::KeyEpochConflict)?;
        self.retired = wrap_retired(&keys.vault, self.vault_id, &keys.retired)?;
        self.vault_key = seal_vault_key(&keys.user.public_key()?, &keys.vault, v, &self.user_id)?;
        self.index_key = wrap_key(&keys.vault, &keys.index, &Aad::index_key(v))?;
        Ok(())
    }

    /// Adopt a newer epoch from the membership log (this member's wrap). Returns whether it
    /// changed.
    pub(crate) fn adopt_epoch(&mut self, epoch: &KeyEpoch, keys: &mut RecordKeys) -> Result<bool> {
        if epoch.epoch <= self.epoch {
            return Ok(false);
        }
        let wrap = epoch.wrap_for(&self.user_id).ok_or(Error::NotMember)?;
        let v = self.vault_id.as_bytes();
        let vault = open_vault_key(&keys.user, wrap, v, &self.user_id)?;
        let index = unwrap_key(&vault, &epoch.index_key, &Aad::index_key(v))?;
        keys.retired = unwrap_retired(&vault, self.vault_id, &epoch.retired)?;
        keys.vault = vault;
        keys.index = index;
        self.epoch = epoch.epoch;
        self.retired.clone_from(&epoch.retired);
        self.vault_key = wrap.to_vec();
        self.index_key.clone_from(&epoch.index_key);
        Ok(true)
    }

    /// Keys of the current epoch for each of `members` (HPKE wraps).
    pub(crate) fn key_epoch(
        &self,
        keys: &RecordKeys,
        members: &[(UserId, &rs_pass_crypto::UserPublicKey)],
    ) -> Result<KeyEpoch> {
        let v = self.vault_id.as_bytes();
        let wraps = members
            .iter()
            .map(|(id, public)| {
                Ok(Wrap {
                    user_id: *id,
                    vault_key: seal_vault_key(public, &keys.vault, v, id)?,
                })
            })
            .collect::<Result<_>>()?;
        Ok(KeyEpoch {
            epoch: self.epoch,
            wraps,
            index_key: self.index_key.clone(),
            retired: self.retired.clone(),
        })
    }

    /// Same epoch, different keys: two devices rotated concurrently.
    pub(crate) fn conflicts_with(&self, join: &JoinInfo) -> bool {
        join.epoch == self.epoch && join.wrapped_index_key != self.index_key
    }

    /// Adopt a newer epoch published in the (verified) join file. Returns whether it changed.
    pub(crate) fn adopt_join(&mut self, join: &JoinInfo, keys: &mut RecordKeys) -> Result<bool> {
        if join.epoch <= self.epoch {
            return Ok(false);
        }
        let v = self.vault_id.as_bytes();
        let vault = open_vault_key(&keys.user, &join.wrapped_vault_key, v, &self.user_id)?;
        let index = unwrap_key(&vault, &join.wrapped_index_key, &Aad::index_key(v))?;
        let retired = unwrap_retired(&vault, self.vault_id, &join.retired)?;
        keys.vault = vault;
        keys.index = index;
        keys.retired = retired;
        self.epoch = join.epoch;
        self.retired.clone_from(&join.retired);
        self.vault_key.clone_from(&join.wrapped_vault_key);
        self.index_key.clone_from(&join.wrapped_index_key);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use rs_pass_crypto::{KdfParams, SigningKey, UserKeyset};
    use rs_pass_model::{Hlc, Item, ItemId, ItemKind, Note, SecretText, Timestamp};
    use rs_pass_sync_proto::{ItemState, Stamp};
    use secrecy::SecretString;

    use super::*;
    use crate::record::{Author, SignedRecord};

    fn note(vault: VaultId) -> Item {
        Item {
            id: ItemId::new_random(),
            vault_id: vault,
            title: "n".into(),
            tags: Vec::new(),
            favorite: false,
            notes: None,
            custom: Vec::new(),
            created: Timestamp(0),
            modified: Timestamp(0),
            kind: ItemKind::Note(Note {
                body: SecretText::from("secret body".to_owned()),
            }),
            deleted_at: None,
            attachments: rs_pass_model::Attachments::default(),
        }
    }

    fn seal(keys: &RecordKeys, header: &Header, wall: u64) -> Result<SignedRecord> {
        let author = Author {
            vault: header.vault_id,
            device: header.device_id,
        };
        let hlc = Hlc::new(wall, 0);
        let state = ItemState::new(
            note(header.vault_id),
            Stamp {
                hlc,
                device: header.device_id,
            },
        );
        SignedRecord::seal(keys, author, hlc, &state)
    }

    #[test]
    fn rotation_locks_out_old_keys_but_keeps_history_readable() -> Result<()> {
        let password = SecretString::from("pw");
        let (mut header, unlocked, _, _) =
            Header::generate(&password, KdfParams::insecure_for_tests())?;
        let mut keys = unlocked.keys;
        let v = header.vault_id.as_bytes();
        // What a revoked device holds: the epoch-1 keys only.
        let old_vault = open_vault_key(&keys.user, &header.vault_key, v, &header.user_id)?;
        let old_index = unwrap_key(&old_vault, &header.index_key, &Aad::index_key(v))?;
        let revoked = RecordKeys {
            vault: old_vault,
            index: old_index,
            device: SigningKey::generate()?,
            user: UserKeyset::generate()?,
            retired: Vec::new(),
        };
        let before = seal(&keys, &header, 1)?;
        header.rotate(&mut keys)?;
        assert_eq!(header.epoch(), 2);
        let after = seal(&keys, &header, 2)?;

        let index = after.open_index(&keys)?;
        assert_eq!(after.open_item(&keys, &index)?.title, "n");
        assert!(
            after.open_index(&revoked).is_err(),
            "old keys cannot read the index tier"
        );
        assert!(
            after.open_item(&revoked, &index).is_err(),
            "old keys cannot read the secret tier"
        );
        let old_index_tier = before.open_index(&keys)?;
        assert!(
            before.open_item(&keys, &old_index_tier).is_ok(),
            "history stays readable"
        );
        Ok(())
    }

    #[test]
    fn retired_keys_survive_persistence_and_second_rotation() -> Result<()> {
        let password = SecretString::from("pw");
        let (mut header, unlocked, _, _) =
            Header::generate(&password, KdfParams::insecure_for_tests())?;
        let mut keys = unlocked.keys;
        let first = seal(&keys, &header, 1)?;
        header.rotate(&mut keys)?;
        header.rotate(&mut keys)?;
        let reloaded = unwrap_retired(&keys.vault, header.vault_id, &header.retired)?;
        assert_eq!(reloaded.iter().map(|r| r.epoch).collect::<Vec<_>>(), [2, 1]);
        let index = first.open_index(&keys)?;
        assert!(first.open_item(&keys, &index).is_ok());
        Ok(())
    }
}
