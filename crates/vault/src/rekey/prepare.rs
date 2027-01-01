//! Verify all credentials before the first sync. A desktop proposal holds only the
//! wrapped replacement and file identities, never a password or an unlocked vault.

use std::path::PathBuf;

use rs_pass_crypto::{Kek, Salt, SecretKey, UserKeyset, derive_kek};
use rs_pass_model::{DeviceId, Timestamp, VaultId};
use secrecy::SecretString;

use super::{NotRekeyed, RekeyStage, Rekeyed, SwitchedVault, distinct, operation_log};
use crate::session::now;
use crate::{EmergencyKit, Error, Result, SyncReport, Vault};

pub(super) struct Target {
    pub(super) salt: Salt,
    pub(super) kek: Kek,
    pub(super) wrapped: Vec<u8>,
}

impl Target {
    pub(super) fn unwrap(&self, vault: &Vault) -> Result<UserKeyset> {
        UserKeyset::unwrap(&self.kek, &self.wrapped, &vault.header.user_id())
            .map_err(|_| Error::Unlock)
    }
}

#[derive(Debug, PartialEq, Eq)]
struct File {
    path: PathBuf,
    id: VaultId,
    device: DeviceId,
    generation: i64,
}

impl File {
    fn of(v: &Vault) -> Result<Self> {
        Ok(Self {
            path: v.store.path().to_owned(),
            id: v.id(),
            device: v.author.device,
            generation: v.sync_generation()?,
        })
    }
}

/// A single-use proposal. Dropping it cancels without staging any decision.
#[derive(Debug)]
pub struct PreparedRekey {
    files: Vec<File>,
    skipped: Vec<NotRekeyed>,
    salt: Salt,
    wrapped: Vec<u8>,
    created: Timestamp,
}

impl PreparedRekey {
    /// Sync and prepare a kit for explicit confirmation in a second command.
    ///
    /// # Errors
    /// Invalid credentials, pending decision, prior change or no eligible files.
    pub fn prepare(
        paths: &[PathBuf],
        password: &SecretString,
        old: &SecretKey,
        sync: impl FnMut(&mut Vault) -> Result<SyncReport>,
    ) -> Result<(Self, EmergencyKit)> {
        let mut batch = Batch::open(paths, password, old, None, |_| Ok(()))?;
        batch.sync(sync)?;
        let (target, kit) = batch.target(password, None)?;
        Ok((
            Self {
                files: batch.files()?,
                skipped: batch.skipped,
                salt: target.salt,
                wrapped: target.wrapped,
                created: kit.created,
            },
            kit,
        ))
    }

    /// Check the saved kit and the files again. No second sync of the same endpoints.
    ///
    /// # Errors
    /// Stale proposal, wrong kit or as [`super::rekey_account`].
    pub fn confirm(
        self,
        paths: &[PathBuf],
        password: &SecretString,
        old: &SecretKey,
        saved: SecretKey,
    ) -> Result<Rekeyed> {
        operation_log::run(|| {
            let mut batch = Batch::open(paths, password, old, None, |_| Ok(()))?;
            if self.files != batch.files()? {
                return Err(Error::KeyEpochConflict);
            }
            batch.skipped = self.skipped;
            let first = batch.reference()?;
            let kek = derive_kek(password, &saved, &self.salt, &first.header.params())?;
            let target = Target {
                salt: self.salt,
                kek,
                wrapped: self.wrapped,
            };
            target.unwrap(first)?;
            let kit = kit(first, saved, self.created);
            batch.apply(&target, kit)
        })
    }
}

fn kit(v: &Vault, secret_key: SecretKey, created: Timestamp) -> EmergencyKit {
    EmergencyKit {
        vault_id: v.id(),
        vault_path: v.store.path().to_owned(),
        secret_key,
        created,
    }
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum State {
    Original,
    Pending,
    Switched,
}

pub(super) struct Batch {
    vaults: Vec<(Vault, State)>,
    skipped: Vec<NotRekeyed>,
}

fn open_file(
    path: &std::path::Path,
    password: &SecretString,
    old: &SecretKey,
    resume: Option<&SecretKey>,
) -> Result<(Vault, State)> {
    if let Some(key) = resume {
        match Vault::unlock(path, password, key) {
            Ok(v) if v.previous_signer()?.is_some() && !v.pending_rekey()? => {
                return Ok((v, State::Switched));
            }
            Ok(_) => return Err(Error::Unlock),
            Err(Error::Unlock) => {}
            Err(e) => return Err(e),
        }
    }
    let vault = Vault::unlock(path, password, old)?;
    if vault.pending_rekey()? {
        if resume.is_none() {
            return Err(Error::KeyEpochConflict);
        }
        Ok((vault, State::Pending))
    } else {
        Ok((vault, State::Original))
    }
}

impl Batch {
    pub(super) fn open(
        paths: &[PathBuf],
        password: &SecretString,
        old: &SecretKey,
        resume: Option<&SecretKey>,
        mut guard: impl FnMut(&mut Vault) -> Result<()>,
    ) -> Result<Self> {
        let mut vaults = Vec::new();
        for path in distinct(paths)? {
            let (mut v, state) = open_file(&path, password, old, resume)?;
            guard(&mut v)?;
            vaults.push((v, state));
        }
        let first = vaults.first().ok_or(Error::Format)?;
        let old_user = vaults
            .iter()
            .find(|(_, state)| *state != State::Switched)
            .map(|(v, _)| &v.user);
        let previous = match old_user {
            Some(user) => user.signing().to_bytes().to_vec(),
            None => first.0.previous_signer()?.ok_or(Error::Unlock)?,
        };
        for (v, state) in &vaults {
            if v.header.user_id() != first.0.header.user_id()
                || v.header.params() != first.0.header.params()
            {
                return Err(Error::Format);
            }
            if *state == State::Switched {
                if v.previous_signer()?.as_deref() != Some(previous.as_slice()) {
                    return Err(Error::Unlock);
                }
            } else if Some(&v.user) != old_user {
                return Err(Error::Format);
            }
        }
        Ok(Self {
            vaults,
            skipped: Vec::new(),
        })
    }

    fn files(&self) -> Result<Vec<File>> {
        self.vaults.iter().map(|(v, _)| File::of(v)).collect()
    }

    fn reference(&self) -> Result<&Vault> {
        self.vaults
            .iter()
            .map(|(v, _)| v)
            .find(|v| !self.skipped.iter().any(|n| n.path == v.store.path()))
            .ok_or(Error::Format)
    }

    pub(super) fn sync(
        &mut self,
        mut sync: impl FnMut(&mut Vault) -> Result<SyncReport>,
    ) -> Result<()> {
        for (v, state) in &mut self.vaults {
            if *state != State::Original {
                continue;
            }
            match preflight(v, &mut sync) {
                Ok(()) => {}
                Err(Error::Rekeyed) => return Err(Error::Rekeyed),
                Err(error) => self
                    .skipped
                    .push(NotRekeyed::new(v, RekeyStage::Skipped, error)),
            }
        }
        if self.skipped.len() == self.vaults.len() {
            return Err(self.skipped.remove(0).error);
        }
        Ok(())
    }

    pub(super) fn target(
        &self,
        password: &SecretString,
        resume: Option<SecretKey>,
    ) -> Result<(Target, EmergencyKit)> {
        let first = self.reference()?;
        let (key, target) = if let Some(key) = resume {
            let target = self.recover(password, &key)?;
            (key, target)
        } else {
            let key = SecretKey::generate()?;
            let salt = Salt::generate()?;
            let kek = derive_kek(password, &key, &salt, &first.header.params())?;
            let wrapped = UserKeyset::generate()?.wrap(&kek, &first.header.user_id())?;
            (key, Target { salt, kek, wrapped })
        };
        Ok((target, kit(first, key, now())))
    }

    fn recover(&self, password: &SecretString, key: &SecretKey) -> Result<Target> {
        let mut target: Option<Target> = None;
        for (v, state) in &self.vaults {
            let (salt, wrapped) = match state {
                State::Original => continue,
                State::Pending => v.pending_target()?,
                State::Switched => (
                    v.header.kdf().0,
                    v.keys.user.wrap(&v.kek, &v.header.user_id())?,
                ),
            };
            let kek = derive_kek(password, key, &salt, &v.header.params())?;
            let candidate = Target { salt, kek, wrapped };
            let public = candidate.unwrap(v)?.public_key()?;
            v.check_successor(&public)?;
            if let Some(current) = &target
                && (current.salt != salt || current.unwrap(v)?.public_key()? != public)
            {
                return Err(Error::KeyEpochConflict);
            }
            target = Some(candidate);
        }
        target.ok_or(Error::Unlock)
    }

    pub(super) fn apply(self, target: &Target, mut kit: EmergencyKit) -> Result<Rekeyed> {
        let mut switched = Vec::new();
        let mut not_rekeyed = self.skipped;
        for (mut v, state) in self.vaults {
            let path = v.store.path().to_owned();
            if not_rekeyed.iter().any(|n| n.path == path) {
                continue;
            }
            if state != State::Switched
                && let Err((stage, error)) = v.change(target, state == State::Pending)
            {
                not_rekeyed.push(NotRekeyed::new(&v, stage, error));
                continue;
            }
            switched.push(SwitchedVault {
                path,
                vault_id: v.id(),
                name: v.name().ok(),
                rotation_error: v.finish_rotation().err(),
            });
        }
        if let Some(first) = switched.first() {
            kit.vault_id = first.vault_id;
            kit.vault_path.clone_from(&first.path);
        } else if not_rekeyed.iter().all(|n| n.stage == RekeyStage::Skipped) {
            return Err(not_rekeyed
                .into_iter()
                .next()
                .map_or(Error::Format, |n| n.error));
        }
        let rekeyed = switched.iter().map(|v| v.path.clone()).collect();
        Ok(Rekeyed {
            kit,
            rekeyed,
            switched,
            not_rekeyed,
        })
    }
}

fn preflight(
    vault: &mut Vault,
    sync: &mut impl FnMut(&mut Vault) -> Result<SyncReport>,
) -> Result<()> {
    if vault.syncs()? {
        let report = sync(vault)?;
        let mut errors = report
            .transport_errors
            .into_iter()
            .map(|(_, e)| e)
            .chain(report.errors.into_iter().map(|(_, e)| e));
        let first = errors.next();
        if errors.any(|e| matches!(e, Error::Rekeyed)) {
            return Err(Error::Rekeyed);
        }
        if let Some(e) = first {
            return Err(e);
        }
        #[cfg(feature = "p2p")]
        if report.unreachable_peers > 0 {
            return Err(rs_pass_sync_p2p::Error::Connect(
                "some Direct peers are unreachable".to_owned(),
            )
            .into());
        }
        if vault.sync_recovering()? {
            return Err(rs_pass_sync_proto::Error::Rollback.into());
        }
    }
    Ok(())
}
