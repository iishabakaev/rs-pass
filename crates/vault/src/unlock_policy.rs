//! Biometric unlock policy shared by the app and the mobile autofill extensions
//! (`docs/tech/crypto.md` § Biometric unlock): one state file, `<data dir>/unlock-policy.cbor`,
//! changed read-modify-write under an exclusive lock on `unlock-policy.lock` and replaced via
//! temp file + rename, so no process loses another's update or reads a torn file.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};

use minicbor::{Decode, Encode};
use rs_pass_model::VaultId;

use crate::{Error, Result};

const DAY_MS: i64 = 24 * 60 * 60 * 1000;
/// No unlock of any kind for this long (unix ms): the master password is asked.
pub const UNUSED_FOR_MS: i64 = 14 * DAY_MS;
/// Failed biometric checks in a row before the master password is asked.
pub const MAX_FAILURES: u32 = 5;
/// Choices of "ask for the master password periodically", days (0 = off).
pub const REMINDER_DAYS: [u32; 4] = [0, 7, 30, 90];

const FILE: &str = "unlock-policy.cbor";
const LOCK: &str = "unlock-policy.lock";

/// Per vault with biometric unlock on, on this device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Encode, Decode)]
pub struct VaultPolicy {
    /// Last unlock of any kind (app or autofill), unix ms; 0 after [`MAX_FAILURES`].
    #[n(0)]
    pub last_unlock_ms: i64,
    /// Last master-password unlock, unix ms (for the reminder).
    #[n(1)]
    pub last_password_ms: Option<i64>,
    /// Failed biometric checks in a row.
    #[n(2)]
    pub failures: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Encode, Decode)]
pub struct PolicyState {
    /// Vault id → its state; absent = biometric unlock off.
    #[n(0)]
    pub vaults: BTreeMap<String, VaultPolicy>,
    /// "Ask for master password periodically", device-wide: days, 0 = off.
    #[n(1)]
    pub reminder_days: u32,
}

impl PolicyState {
    /// Biometric unlock of `vault` may be offered at `now_ms`: on, used within 14 days, no
    /// failure lockout, reminder not due.
    #[must_use]
    pub fn allows(&self, vault: VaultId, now_ms: i64) -> bool {
        self.vaults.get(&vault.to_string()).is_some_and(|v| {
            within(v.last_unlock_ms, UNUSED_FOR_MS, now_ms)
                && (self.reminder_days == 0
                    || v.last_password_ms
                        .is_some_and(|t| within(t, i64::from(self.reminder_days) * DAY_MS, now_ms)))
        })
    }

    #[must_use]
    pub fn enabled(&self, vault: VaultId) -> bool {
        self.vaults.contains_key(&vault.to_string())
    }

    /// Turned on after the master password (or right after creating the vault).
    pub fn turn_on(&mut self, vault: VaultId, now_ms: i64) {
        self.vaults.insert(
            vault.to_string(),
            VaultPolicy {
                last_unlock_ms: now_ms,
                last_password_ms: Some(now_ms),
                failures: 0,
            },
        );
    }

    /// Off: rekey, changed biometrics, or by the user.
    pub fn turn_off(&mut self, vault: VaultId) {
        self.vaults.remove(&vault.to_string());
    }

    /// A successful unlock, in the app or an autofill extension: restarts the 14 days and the
    /// failure count; a master-password one also the reminder. Nothing while off.
    pub fn unlocked(&mut self, vault: VaultId, by_password: bool, now_ms: i64) {
        if let Some(v) = self.vaults.get_mut(&vault.to_string()) {
            v.last_unlock_ms = now_ms;
            v.failures = 0;
            if by_password {
                v.last_password_ms = Some(now_ms);
            }
        }
    }

    /// A failed biometric check; the last allowed one requires the master password.
    pub fn failed(&mut self, vault: VaultId) {
        if let Some(v) = self.vaults.get_mut(&vault.to_string()) {
            v.failures += 1;
            if v.failures >= MAX_FAILURES {
                v.failures = 0;
                v.last_unlock_ms = 0;
            }
        }
    }
}

/// `t` is in `[now - span, now]` (a clock set back does not extend it).
fn within(t: i64, span: i64, now_ms: i64) -> bool {
    t > 0 && (0..span).contains(&now_ms.saturating_sub(t))
}

/// The state file of a data dir.
#[derive(Debug, Clone)]
pub struct UnlockPolicy {
    dir: PathBuf,
}

impl UnlockPolicy {
    #[must_use]
    pub fn new(data_dir: &Path) -> Self {
        Self {
            dir: data_dir.to_owned(),
        }
    }

    /// Whether the state file exists (migration of older app preferences).
    #[must_use]
    pub fn exists(&self) -> bool {
        self.dir.join(FILE).is_file()
    }

    /// Current state; empty when there is no file yet.
    ///
    /// # Errors
    /// [`Error::Io`], also for an unreadable file.
    pub fn read(&self) -> Result<PolicyState> {
        match std::fs::read(self.dir.join(FILE)) {
            Ok(bytes) => minicbor::decode(&bytes).map_err(|_| Error::Io {
                op: "read unlock policy",
                source: std::io::ErrorKind::InvalidData.into(),
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(PolicyState::default()),
            Err(source) => Err(Error::Io {
                op: "read unlock policy",
                source,
            }),
        }
    }

    /// Read, change, write, under the lock shared with the other processes of the data dir.
    ///
    /// # Errors
    /// [`Error::Io`], also for an unreadable file.
    pub fn update<T>(&self, change: impl FnOnce(&mut PolicyState) -> T) -> Result<T> {
        let _lock = self.lock()?;
        let mut state = self.read()?;
        let out = change(&mut state);
        let bytes = minicbor::to_vec(&state).map_err(|_| Error::Io {
            op: "encode unlock policy",
            source: std::io::ErrorKind::InvalidData.into(),
        })?;
        crate::locked::write_private(&self.dir.join(FILE), &bytes).map_err(|source| Error::Io {
            op: "write unlock policy",
            source,
        })?;
        Ok(out)
    }

    /// Held until dropped.
    fn lock(&self) -> Result<File> {
        let io = |source| Error::Io {
            op: "lock unlock policy",
            source,
        };
        std::fs::create_dir_all(&self.dir).map_err(io)?;
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.dir.join(LOCK))
            .map_err(io)?;
        file.lock().map_err(io)?;
        Ok(file)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 100 * DAY_MS;

    fn on(days_since_unlock: i64, days_since_password: i64) -> (PolicyState, VaultId) {
        let vault = VaultId::new_random();
        let mut s = PolicyState::default();
        s.turn_on(vault, NOW - days_since_password * DAY_MS);
        s.vaults
            .get_mut(&vault.to_string())
            .expect("on")
            .last_unlock_ms = NOW - days_since_unlock * DAY_MS;
        (s, vault)
    }

    #[test]
    fn any_unlock_within_14_days_keeps_it_allowed() {
        let (mut s, vault) = on(13, 60);
        assert!(s.allows(vault, NOW));
        let (stale, other) = on(14, 14);
        assert!(!stale.allows(other, NOW));
        s.vaults
            .get_mut(&vault.to_string())
            .expect("on")
            .last_unlock_ms = NOW + DAY_MS;
        assert!(!s.allows(vault, NOW), "clock moved back");
        assert!(!PolicyState::default().allows(vault, NOW), "off");
    }

    #[test]
    fn a_biometric_unlock_restarts_the_14_days_but_not_the_reminder() {
        let (mut s, vault) = on(13, 13);
        s.reminder_days = 30;
        s.unlocked(vault, false, NOW);
        assert!(s.allows(vault, NOW + 13 * DAY_MS));
        assert!(
            !s.allows(vault, NOW + 17 * DAY_MS + 1),
            "30 days since the password"
        );
        s.unlocked(vault, true, NOW + 18 * DAY_MS);
        assert!(s.allows(vault, NOW + 18 * DAY_MS));
    }

    #[test]
    fn five_failures_require_the_password() {
        let (mut s, vault) = on(0, 0);
        for _ in 1..MAX_FAILURES {
            s.failed(vault);
        }
        assert!(s.allows(vault, NOW));
        s.failed(vault);
        assert!(!s.allows(vault, NOW));
        s.unlocked(vault, true, NOW);
        assert!(s.allows(vault, NOW));
    }

    #[test]
    fn updates_persist_and_a_missing_file_is_empty() -> Result<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let policy = UnlockPolicy::new(dir.path());
        assert!(!policy.exists());
        assert_eq!(policy.read()?, PolicyState::default());
        let vault = VaultId::new_random();
        policy.update(|s| s.turn_on(vault, NOW))?;
        policy.update(|s| s.reminder_days = 7)?;
        let again = UnlockPolicy::new(dir.path()).read()?;
        assert!(again.enabled(vault));
        assert_eq!(again.reminder_days, 7);
        Ok(())
    }

    #[test]
    fn concurrent_updates_are_not_lost() -> Result<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let vault = VaultId::new_random();
        UnlockPolicy::new(dir.path()).update(|s| s.turn_on(vault, NOW))?;
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    UnlockPolicy::new(dir.path())
                        .update(|s| s.vaults.get_mut(&vault.to_string()).expect("on").failures += 1)
                });
            }
        });
        let state = UnlockPolicy::new(dir.path()).read()?;
        assert_eq!(state.vaults[&vault.to_string()].failures, 8);
        Ok(())
    }
}
