use std::sync::{Arc, Barrier};

use rs_pass_crypto::{Kek, SecretKey};
use rs_pass_model::{Hlc, VaultId};
use rs_pass_vault::{FileSecretKeyStore, OsKeyring, SecretKeyStore, UnlockPolicy, Vault};
use secrecy::{ExposeSecret as _, SecretString};
use tauri::Manager as _;

use crate::biometric::{
    Availability, Biometric, HardwareKeyStore, MemoryStore, Method, StoreFailure,
};
use crate::commands::{biometric, tests::PASSWORD};
use crate::error::{CommandResult, ErrorCode};
use crate::state::Session;

struct Delayed<T> {
    inner: T,
    gate: Arc<Barrier>,
}

impl<T> Delayed<T> {
    fn wait(&self) {
        self.gate.wait();
        self.gate.wait();
    }
}

impl SecretKeyStore for Delayed<FileSecretKeyStore> {
    fn load(&self, id: VaultId) -> rs_pass_vault::Result<Option<SecretKey>> {
        let key = self.inner.load(id)?;
        self.wait();
        Ok(key)
    }

    fn save(&self, id: VaultId, key: &SecretKey) -> rs_pass_vault::Result<()> {
        self.inner.save(id, key)
    }

    fn forget(&self, id: VaultId) -> rs_pass_vault::Result<()> {
        self.inner.forget(id)
    }
}

impl HardwareKeyStore for Delayed<MemoryStore> {
    fn method(&self) -> Option<Method> {
        self.inner.method()
    }

    fn available(&self) -> Availability {
        self.inner.available()
    }

    fn store(&self, id: VaultId, kek: &Kek) -> Result<(), StoreFailure> {
        self.inner.store(id, kek)
    }

    fn load(&self, id: VaultId) -> Result<Kek, StoreFailure> {
        let kek = self.inner.load(id)?;
        self.wait();
        Ok(kek)
    }

    fn delete(&self, id: VaultId) -> Result<(), StoreFailure> {
        self.inner.delete(id)
    }
}

fn race(use_biometric: bool, compete: bool) -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let gate = Arc::new(Barrier::new(2));
    let path = dir.path().join("vault.rspass");
    let password = SecretString::from(PASSWORD);
    let (vault, kit) = Vault::create_for_tests(&path, &password)?;
    let id = vault.id();
    let keys = FileSecretKeyStore::new(dir.path().join("keys"));
    keys.save(id, &kit.secret_key)?;
    let store = MemoryStore::default();
    store.store(id, vault.kek()).expect("store");
    drop(vault);
    let mut s = Session::with_key_store(
        path,
        Box::new(Delayed {
            inner: keys,
            gate: gate.clone(),
        }),
    );
    s.biometric = Biometric::new(Box::new(Delayed {
        inner: store,
        gate: gate.clone(),
    }));
    let policy = UnlockPolicy::new(dir.path());
    policy.update(|p| {
        p.turn_on(id, jiff::Timestamp::now().as_millisecond());
        p.failed(id);
    })?;
    let app = tauri::test::mock_app();
    app.manage(s);
    let s = app.state::<Session>();
    let mut starts = 0;
    std::thread::scope(|scope| {
        let handle = app.handle().clone();
        let late = scope.spawn(|| {
            tauri::async_runtime::block_on(super::unlock_from(
                handle,
                move |s, generation| {
                    if use_biometric {
                        biometric::unlock_at(s, generation)
                    } else {
                        super::unlock_at(s, generation, &SecretString::from(PASSWORD), None)
                    }
                },
                |_| starts += 1,
            ))
        });
        gate.wait();
        let winner = if compete {
            Some(super::unlock(
                &s,
                &password,
                Some(&kit.secret_key.to_text()),
            ))
        } else {
            if use_biometric {
                let background = crate::background::Background::default();
                background.suspended(1);
                assert!(background.resumed(120_001, s.settings().background_lock()));
            }
            // Both the tray handler and mobile resume call this even for an empty slot.
            assert!(!s.lock());
            None
        };
        let generation = s.generation();
        gate.wait();
        let result = late.join().expect("late result");
        winner.transpose().expect("first unlock");
        assert_eq!(s.is_unlocked(), compete);
        assert_eq!(s.generation(), generation);
        assert!(matches!(
            result.unwrap_err().code,
            ErrorCode::Locked | ErrorCode::AlreadyInitialized
        ));
    });
    assert_eq!(starts, 0, "no Unlocked broadcast or sync startup");
    let entry = &policy.read()?.vaults[&id.to_string()];
    assert_eq!(entry.failures, u32::from(!compete));
    Ok(())
}

#[test]
fn lock_cancels_pending_password() -> CommandResult<()> {
    race(false, false)
}

#[test]
fn lock_cancels_pending_biometry() -> CommandResult<()> {
    race(true, false)
}

#[test]
fn the_second_unlock_cannot_replace_the_first_window() -> CommandResult<()> {
    race(false, true)?;
    race(true, true)
}

#[test]
fn lock_between_install_and_worker_reply_suppresses_startup() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = crate::commands::tests::session(&dir);
    super::create(&s, &SecretString::from(PASSWORD))?;
    s.lock();
    let app = tauri::test::mock_app();
    app.manage(s);
    let mut starts = 0;
    for lock in [true, false] {
        let result = tauri::async_runtime::block_on(super::unlock_from(
            app.handle().clone(),
            move |s, generation| {
                super::unlock_at(s, generation, &SecretString::from(PASSWORD), None)?;
                if lock {
                    s.lock();
                }
                Ok(())
            },
            |_| starts += 1,
        ));
        if lock {
            assert_eq!(result.unwrap_err().code, ErrorCode::Locked);
            assert_eq!(starts, 0);
        } else {
            result?;
            assert_eq!(starts, 1);
        }
    }
    Ok(())
}

#[test]
fn only_the_matching_profile_migrates_the_legacy_key_and_head() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vault.rspass");
    let password = SecretString::from(PASSWORD);
    let (vault, kit) = Vault::create_for_tests(&path, &password)?;
    let id = vault.id();
    drop(vault);
    let root = dir.path().join("os");
    let legacy = root.join("rs-pass");
    std::fs::create_dir_all(&legacy).expect("fixture");
    let other = OsKeyring::for_tests(&root, &dir.path().join("other"))?;
    let profile = OsKeyring::for_tests(&root, dir.path())?;
    let s = Session::with_key_store(path, Box::new(profile));
    let write = |key: &SecretKey| {
        std::fs::write(legacy.join(id.to_string()), key.to_text().expose_secret()).expect("key");
    };
    let (_, foreign) = Vault::create_for_tests(&dir.path().join("other.rspass"), &password)?;
    write(&foreign.secret_key);
    std::fs::write(legacy.join(format!("{id}.head")), "7.1").expect("head");
    assert_eq!(
        super::unlock(&s, &password, None).unwrap_err().code,
        ErrorCode::SecretKeyRequired
    );
    assert!(s.key_store.load(id)?.is_none() && s.key_store.load_head(id)?.is_none());
    write(&kit.secret_key);
    super::unlock(&s, &password, None)?;
    assert_eq!(s.key_store.load_head(id)?, Some(Hlc::new(7, 1)));
    assert!(other.load(id)?.is_none() && other.load_head(id)?.is_none());
    write(&foreign.secret_key);
    s.verify_password(&password)?;
    s.lock();
    super::unlock(&s, &password, None)
}
