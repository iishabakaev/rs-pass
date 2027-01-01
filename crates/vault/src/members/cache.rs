//! Roster and verified revocations, kept with the rows they were derived from. Reading those
//! rows is cheap; folding the membership log and verifying signatures is not, and writes,
//! bound checks and every pulled revocation need them. Any change to the rows (by this
//! session, a rolled-back batch or another process) misses the cache.

use std::cell::RefCell;
use std::collections::HashMap;

use rs_pass_model::DeviceId;
use rs_pass_sync_proto::DeviceRevocation;
use rs_pass_sync_proto::membership::Roster;

use super::ANCHOR;
use crate::store::Store;
use crate::{Result, Vault};

/// Verified revocations by device, with their `pushed` flag.
pub(crate) type Revocations = HashMap<DeviceId, (DeviceRevocation, bool)>;

/// What the roster is folded from: anchor and entry hashes (an entry is stored under the
/// hash of its bytes). `None`: never shared.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RosterRows {
    anchor: Vec<u8>,
    hashes: Vec<Vec<u8>>,
}

/// What revocations are verified against, and the stored rows.
#[derive(Debug, PartialEq, Eq)]
struct RevocationRows {
    roster: Option<RosterRows>,
    /// This account's signing key: the authority of a vault never shared.
    user: [u8; 32],
    rows: Vec<(Vec<u8>, bool)>,
}

#[derive(Debug, Default)]
pub(crate) struct MemberCache {
    roster: RefCell<Option<(Option<RosterRows>, Option<Roster>)>>,
    revocations: RefCell<Option<(RevocationRows, Revocations)>>,
}

fn roster_rows(store: &Store) -> Result<Option<RosterRows>> {
    let Some(anchor) = store.meta::<Vec<u8>>(ANCHOR)? else {
        return Ok(None);
    };
    let conn = store.conn();
    let mut stmt = conn.prepare_cached("SELECT hash FROM membership ORDER BY hash")?;
    let hashes = stmt
        .query_map([], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    Ok(Some(RosterRows { anchor, hashes }))
}

impl Vault {
    /// Folded membership, if this vault has a log.
    pub(crate) fn roster(&self) -> Result<Option<Roster>> {
        let rows = roster_rows(&self.store)?;
        if let Some((cached, roster)) = &*self.member_cache.roster.borrow()
            && *cached == rows
        {
            return Ok(roster.clone());
        }
        let roster = match rows {
            Some(_) => super::load_roster(&self.store, self.id())?,
            None => None,
        };
        *self.member_cache.roster.borrow_mut() = Some((rows, roster.clone()));
        Ok(roster)
    }

    /// Verified revocations by device: `(revocation, pushed)`.
    pub(crate) fn revocations(&self) -> Result<Revocations> {
        let rows = RevocationRows {
            roster: roster_rows(&self.store)?,
            user: self.user.signing().to_bytes(),
            rows: crate::store::revocations(self.store.conn())?,
        };
        if let Some((cached, map)) = &*self.member_cache.revocations.borrow()
            && *cached == rows
        {
            return Ok(map.clone());
        }
        let mut map = HashMap::new();
        for (cbor, pushed) in &rows.rows {
            let Ok(r) = DeviceRevocation::from_cbor(cbor) else {
                continue;
            };
            if self.with_authority(|a| a.verify_revocation(&r).is_ok())? {
                map.insert(r.device_id, (r, *pushed));
            }
        }
        *self.member_cache.revocations.borrow_mut() = Some((rows, map.clone()));
        Ok(map)
    }
}

#[cfg(test)]
mod tests {
    use rs_pass_sync_proto::membership::Role;
    use secrecy::SecretString;

    use super::*;
    use crate::Error;

    fn members(vault: &Vault) -> Result<Option<usize>> {
        Ok(vault.roster()?.map(|r| r.members.len()))
    }

    #[test]
    fn roster_follows_rolled_back_and_outside_changes() -> Result<()> {
        let dir = tempfile::tempdir().map_err(|e| Error::KeyStore(e.to_string()))?;
        let path = dir.path().join("v");
        let password = SecretString::from("pw");
        let (mut vault, _) = Vault::create_for_tests(&path, &password)?;
        let (bob, _) = Vault::create_for_tests(&dir.path().join("b"), &password)?;
        let (carol, _) = Vault::create_for_tests(&dir.path().join("c"), &password)?;
        assert_eq!(members(&vault)?, None);
        vault.share(bob.member_key(), Role::Editor)?;
        assert_eq!(members(&vault)?, Some(2));
        let failed: Result<()> = vault.batch(|v| {
            v.share(carol.member_key(), Role::Viewer)?;
            assert_eq!(members(v)?, Some(3));
            Err(Error::ReadOnly)
        });
        assert!(failed.is_err());
        assert_eq!(members(&vault)?, Some(2), "rolled back");
        rusqlite::Connection::open(&path)?.execute("DELETE FROM meta WHERE key = ?1", [ANCHOR])?;
        assert_eq!(members(&vault)?, None, "changed by another connection");
        Ok(())
    }
}
