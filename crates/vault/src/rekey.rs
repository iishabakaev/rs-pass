//! A signed account change is recoverable even if publication or the local switch fails.

mod decision;
mod operation_log;
mod prepare;

use std::path::{Path, PathBuf};

use rs_pass_crypto::{Kek, Salt, SecretKey, UserKeyset};
use rs_pass_model::VaultId;
use rs_pass_sync_proto::membership::Role;
use secrecy::SecretString;

use crate::store::add_device;
use crate::sync::{OWN_CURSOR, cursor_key};
use crate::{EmergencyKit, Error, Result, SyncReport, Vault};
pub use prepare::PreparedRekey;
use prepare::{Batch, Target};

/// Keep both kits while any file still needs the old key. Only a committed header
/// switch puts a file in `switched`, even if the subsequent rotation fails.
#[derive(Debug)]
pub struct Rekeyed {
    pub kit: EmergencyKit,
    /// Paths on the new Secret Key, in input order (including previously switched on resume).
    pub rekeyed: Vec<PathBuf>,
    pub switched: Vec<SwitchedVault>,
    pub not_rekeyed: Vec<NotRekeyed>,
}

#[derive(Debug)]
pub struct SwitchedVault {
    pub path: PathBuf,
    pub vault_id: VaultId,
    pub name: Option<String>,
    pub rotation_error: Option<Error>,
}

/// Last known state of a file whose local header still uses the old key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RekeyStage {
    /// No succession staged.
    Skipped,
    /// Saved locally (including Direct's local log), with no transport receipt.
    Staged,
    /// A signed decision exists. Publication may have reached the transport.
    Unconfirmed,
    /// A folder or server accepted the append, but the local header did not switch.
    Announced,
}

#[derive(Debug)]
pub struct NotRekeyed {
    pub path: PathBuf,
    pub vault_id: VaultId,
    pub name: Option<String>,
    pub stage: RekeyStage,
    pub error: Error,
}

impl NotRekeyed {
    fn new(vault: &Vault, stage: RekeyStage, error: Error) -> Self {
        Self {
            path: vault.store.path().to_owned(),
            vault_id: vault.id(),
            name: vault.name().ok(),
            stage,
            error,
        }
    }
}

impl Rekeyed {
    #[must_use]
    pub fn complete(&self) -> bool {
        self.not_rekeyed.is_empty() && self.switched.iter().all(|v| v.rotation_error.is_none())
    }

    /// The rekeyed vaults opened with the new Secret Key (one key derivation for all, they share
    /// the new salt), [`crate::VAULTS_AT_ONCE`] at a time; results in [`Self::rekeyed`] order.
    #[must_use]
    pub fn reopen(&self, password: &SecretString) -> Vec<(PathBuf, Result<Vault>)> {
        let Some(first) = self.rekeyed.first() else {
            return Vec::new();
        };
        let kek = Vault::unlock_key(first, password, &self.kit.secret_key);
        crate::each_vault(self.rekeyed.clone(), |path| {
            let opened = match &kek {
                Ok(kek) => Vault::unlock_with_key(&path, kek),
                Err(_) => Vault::unlock(&path, password, &self.kit.secret_key),
            };
            (path, opened)
        })
    }
}

/// Rekey files belonging to one account. For interactive clients use
/// [`PreparedRekey`] or [`Vault::rekey_account_with_kit_delivery`].
///
/// # Errors
/// Invalid credentials, a change on another device or no file could proceed.
/// Once a decision is durable, inspect both lists in the returned report.
pub fn rekey_account(
    paths: &[PathBuf],
    password: &SecretString,
    secret_key: &SecretKey,
) -> Result<Rekeyed> {
    Vault::rekey_account_with_kit_delivery(paths, password, secret_key, |_| Ok(()))
}

impl Vault {
    /// Inject a late failure for client integration tests without exposing the database.
    ///
    /// # Errors
    /// SQLite could not install or remove the fixture.
    #[cfg(feature = "test-util")]
    pub fn reject_rekey_header_for_tests(&self, reject: bool) -> Result<()> {
        self.store.conn().execute_batch(if reject {
            "CREATE TRIGGER reject_rekey_header BEFORE UPDATE ON meta
             WHEN NEW.key = 'kdf_salt' BEGIN SELECT RAISE(ABORT, 'header write'); END;"
        } else {
            "DROP TRIGGER reject_rekey_header"
        })?;
        Ok(())
    }

    /// Fail only the post-commit owner rotation in client integration tests.
    ///
    /// # Errors
    /// SQLite could not install or remove the fixture.
    #[cfg(feature = "test-util")]
    pub fn reject_rekey_rotation_for_tests(&self, reject: bool) -> Result<()> {
        self.store.conn().execute_batch(if reject {
            "CREATE TRIGGER reject_rekey_rotation BEFORE UPDATE ON meta
             WHEN NEW.key = 'key_epoch' AND NEW.value > OLD.value
             BEGIN SELECT RAISE(ABORT, 'rotation write'); END;"
        } else {
            "DROP TRIGGER reject_rekey_rotation"
        })?;
        Ok(())
    }

    /// Deliver the proposed kit after sync, before signing any succession.
    ///
    /// # Errors
    /// As [`rekey_account`], or a delivery error before any key changes.
    pub fn rekey_account_with_kit_delivery(
        paths: &[PathBuf],
        password: &SecretString,
        secret_key: &SecretKey,
        deliver: impl FnOnce(&EmergencyKit) -> Result<()>,
    ) -> Result<Rekeyed> {
        Self::rekey_guarded(
            paths,
            password,
            secret_key,
            None,
            |_| Ok(()),
            Self::sync_now,
            deliver,
        )
    }

    /// Check every opened file before syncing or delivering. With `resume`, require a
    /// matching decision or switched file and reuse its keyset. No new kit is delivered.
    ///
    /// # Errors
    /// As [`Self::rekey_account_with_kit_delivery`], including guard or resume mismatch.
    pub fn rekey_guarded(
        paths: &[PathBuf],
        password: &SecretString,
        old: &SecretKey,
        resume: Option<SecretKey>,
        guard: impl FnMut(&mut Vault) -> Result<()>,
        sync: impl FnMut(&mut Vault) -> Result<SyncReport>,
        deliver: impl FnOnce(&EmergencyKit) -> Result<()>,
    ) -> Result<Rekeyed> {
        operation_log::run(|| {
            let mut batch = Batch::open(paths, password, old, resume.as_ref(), guard)?;
            let (target, kit) = if let Some(key) = resume {
                // Check the saved identity before contacting any skipped destination.
                let recovered = batch.target(password, Some(key))?;
                batch.sync(sync)?;
                recovered
            } else {
                batch.sync(sync)?;
                let proposal = batch.target(password, None)?;
                deliver(&proposal.1)?;
                proposal
            };
            batch.apply(&target, kit)
        })
    }

    fn change(&mut self, target: &Target, pending: bool) -> Result<(), (RekeyStage, Error)> {
        use RekeyStage::{Skipped, Unconfirmed};
        if !pending {
            self.stage_succession(target).map_err(|e| (Skipped, e))?;
        }
        let stage = self
            .publish_succession(target, pending)
            .map_err(|e| (Unconfirmed, e))?;
        let keyset = target.unwrap(self).map_err(|e| (stage, e))?;
        self.switch_keys(&target.kek, keyset, target.salt)
            .map_err(|e| (stage, e))
    }

    fn finish_rotation(&mut self) -> Result<()> {
        if let Some(roster) = self.roster()?
            && roster.rekeyed.contains(&self.header.user_id())
            && self.my_role()? == Some(Role::Owner)
        {
            self.rotate_for_members()?;
        }
        Ok(())
    }

    /// Step 2 (local): new account block and device; owners rotate the keys (others' owners
    /// do on their next sync).
    fn switch_keys(&mut self, kek: &Kek, keyset: UserKeyset, salt: Salt) -> Result<()> {
        let new_public = keyset.public_key()?;
        let (header, device, row) = self.header.rekeyed(kek, &keyset, salt, &self.keys)?;
        let tx = rusqlite::Transaction::new_unchecked(
            self.store.conn(),
            rusqlite::TransactionBehavior::Immediate,
        )?;
        self.rewrap_local(&tx, kek)?;
        header.write(&tx)?;
        add_device(&tx, &row)?;
        let clock = self.stage_hotp_rekey(row.id, &device)?;
        tx.execute(
            "INSERT INTO meta(key,value) SELECT ?1,value FROM meta WHERE key=?2
            ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            rusqlite::params![cursor_key(self.author.device), OWN_CURSOR],
        )?;
        tx.execute(
            "DELETE FROM meta WHERE key IN (?1, ?2)",
            [OWN_CURSOR, crate::sync::PUSHED],
        )?;
        decision::finish(&tx, self.user.signing().to_bytes())?;
        tx.commit()?;
        self.clock = clock;
        self.devices.insert(row.id, device.verifying_key());
        self.author.device = row.id;
        self.header = header;
        self.keys.device = device;
        self.keys.user = keyset;
        self.kek = crate::header::copy_kek(kek);
        self.user = new_public;
        Ok(())
    }
}

/// Keep the caller's spelling and order. Distinct copies can share a vault id.
fn distinct(paths: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut seen = std::collections::HashSet::new();
    let mut unique = Vec::new();
    for path in paths {
        let canonical = path.canonicalize().map_err(|source| Error::Io {
            op: "resolve vault path",
            source,
        })?;
        if seen.insert(canonical) {
            unique.push(path.clone());
        }
    }
    Ok(unique)
}

/// Files of the account in `dir`, with `extra` first.
///
/// # Errors
/// As [`crate::vaults_in`], or the file cannot be resolved.
pub fn account_vaults(dir: &Path, account: &Vault, extra: &Path) -> Result<Vec<PathBuf>> {
    let mut paths = vec![extra.to_owned()];
    paths.extend(
        crate::vaults_in(dir)?
            .into_iter()
            .filter(|v| v.account == account.header.user_id())
            .map(|v| v.path),
    );
    distinct(&paths)
}

#[cfg(test)]
mod tests;
