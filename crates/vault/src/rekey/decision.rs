//! Persist the signed decision before contacting a transport. Lost acknowledgements
//! must never cause a different succession to be signed from the same old identity.

use rs_pass_crypto::{Purpose, Salt};
use rs_pass_sync_proto::membership::{Bound, MemberKey, Op, succession_message};
use rusqlite::Connection;

use super::{RekeyStage, prepare::Target};
use crate::members::load_roster;
use crate::store::set_meta;
use crate::sync::{OWN_CURSOR, cursor_key};
use crate::{Error, Result, Vault};

const ENTRY: &str = "rekey.entry";
const SALT: &str = "rekey.salt";
const WRAPPED: &str = "rekey.keyset";
const GENERATION: &str = "rekey.generation";
const PREVIOUS: &str = "rekey.previous";

pub(super) fn finish(tx: &Connection, previous: [u8; 32]) -> Result<()> {
    set_meta(tx, PREVIOUS, &previous)?;
    tx.execute(
        "DELETE FROM meta WHERE key IN (?1, ?2, ?3, ?4)",
        [ENTRY, SALT, WRAPPED, GENERATION],
    )?;
    Ok(())
}

impl Vault {
    pub(crate) fn pending_rekey(&self) -> Result<bool> {
        Ok(self.store.meta::<Vec<u8>>(ENTRY)?.is_some())
    }

    pub(super) fn previous_signer(&self) -> Result<Option<Vec<u8>>> {
        self.store.meta(PREVIOUS)
    }

    pub(super) fn pending_target(&self) -> Result<(Salt, Vec<u8>)> {
        let bytes = self.store.meta::<Vec<u8>>(SALT)?.ok_or(Error::Format)?;
        let salt = Salt::from_bytes(bytes.try_into().map_err(|_| Error::Format)?);
        Ok((salt, self.store.meta(WRAPPED)?.ok_or(Error::Format)?))
    }

    pub(super) fn stage_succession(&mut self, target: &Target) -> Result<()> {
        self.start_membership()?;
        let keyset = target.unwrap(self)?;
        let new_public = keyset.public_key()?;
        self.batch(|vault| {
            let me = vault.header.user_id();
            if vault.pending_rekey()?
                || vault.header.device_id != crate::header::Header::read(&vault.store)?.device_id
            {
                return Err(Error::KeyEpochConflict);
            }
            vault.check_successor(&vault.user)?;
            let pending = u64::try_from(vault.pending_frames()? + 1).map_err(|_| Error::Format)?;
            let mut bounds = vault.own_device_bounds()?;
            for b in &mut bounds {
                if b.device_id == vault.author.device {
                    b.accepted_until =
                        b.accepted_until.checked_add(pending).ok_or(Error::Format)?;
                }
            }
            let message =
                succession_message(vault.id(), &me, vault.user.signing(), new_public.signing());
            let accepted = keyset.signing_key().sign(Purpose::Succession, &message);
            let hash = vault.sign_entry_hash(Op::Succession {
                key: MemberKey {
                    user_id: me,
                    public: new_public,
                },
                accepted,
                bounds,
            })?;
            let conn = vault.store.conn();
            set_meta(conn, ENTRY, &hash)?;
            set_meta(conn, SALT, target.salt.as_bytes())?;
            set_meta(conn, WRAPPED, &target.wrapped)?;
            set_meta(conn, GENERATION, &vault.sync_generation()?)
        })
    }

    pub(super) fn check_successor(&self, expected: &rs_pass_crypto::UserPublicKey) -> Result<()> {
        let roster = self.roster()?.ok_or(Error::Format)?;
        let member = roster
            .active(&self.header.user_id())
            .ok_or(Error::NotMember)?;
        if member.key.public != *expected {
            return Err(Error::Rekeyed);
        }
        Ok(())
    }

    pub(super) fn publish_succession(
        &mut self,
        target: &Target,
        retry: bool,
    ) -> Result<RekeyStage> {
        self.check_successor(&target.unwrap(self)?.public_key()?)?;
        if self.store.meta::<i64>(GENERATION)? != Some(self.sync_generation()?) {
            return Err(Error::NotAttached);
        }
        let pushed: bool = self.store.conn().query_row(
            "SELECT pushed FROM membership WHERE hash = (SELECT value FROM meta WHERE key = ?1)",
            [ENTRY],
            |r| r.get(0),
        )?;
        if self.sync_targets()?.is_empty() {
            if !pushed && self.p2p_mode()? {
                let out = self.collect_outgoing()?.ok_or(Error::Format)?;
                self.pushed(&out)?;
            }
            return Ok(RekeyStage::Staged);
        }
        if pushed {
            return Ok(RekeyStage::Announced);
        }
        let transport = self.open_transport()?.ok_or(Error::NotAttached)?;
        let roster = load_roster(&self.store, self.id())?.ok_or(Error::Format)?;
        let out = self.collect_outgoing()?.ok_or(Error::Format)?;
        let (start, rest) = if retry {
            // The previous append may have succeeded even though pushed() did not.
            // Compare verified wire frames, including a possible partial append.
            let read = transport.read(self.author.device, &roster, Some(&out.start))?;
            if !out.frames.starts_with(&read.raw) || read.incomplete_tail {
                return Err(rs_pass_sync_proto::Error::Fork.into());
            }
            (read.cursor, &out.frames[read.raw.len()..])
        } else {
            (out.start, out.frames.as_slice())
        };
        if !rest.is_empty() {
            transport.push(self.author.device, &roster, &start, rest)?;
            #[cfg(test)]
            super::tests::receive_reply(self)?;
        }
        self.pushed(&out)?;
        Ok(RekeyStage::Announced)
    }

    /// Every device of this account here, bounded at what this device merged (its own log:
    /// what it pushed).
    fn own_device_bounds(&self) -> Result<Vec<Bound>> {
        let me = self.header.user_id();
        let roster = load_roster(&self.store, self.id())?.ok_or(Error::Format)?;
        crate::members::devices_of(&self.store, &roster, &me)?
            .into_iter()
            .map(|device_id| {
                let key = if device_id == self.author.device {
                    OWN_CURSOR.to_owned()
                } else {
                    cursor_key(device_id)
                };
                Ok(Bound {
                    device_id,
                    accepted_until: self.cursor(&key)?.map_or(0, |c| c.seq),
                })
            })
            .collect()
    }
}
