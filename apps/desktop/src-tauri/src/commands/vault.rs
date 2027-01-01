use std::path::Path;

use rs_pass_crypto::{Kek, SecretKey};
use rs_pass_diagnostics::{Cause, Step};
use rs_pass_model::VaultId;
use rs_pass_vault::{Vault, VaultFile};
use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;
use specta::Type;
use tauri::{AppHandle, Manager as _, Runtime, State};
use tauri_specta::Event;

use super::blocking;
use crate::error::{CommandError, CommandResult, ErrorCode, at, command, internal};
use crate::item_view::iso;
use crate::state::{Account, Session};

#[derive(Debug, Clone, Copy, Serialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum VaultStatus {
    Uninitialized,
    Locked,
    Unlocked,
}

#[derive(Serialize, Type)]
pub struct EmergencyKit {
    pub account_id: String,
    /// Shown on the Emergency Kit screen. Not in `Debug`.
    pub secret_key: String,
    /// When the Secret Key was made; `null` when shown again later (not stored).
    pub created: Option<String>,
}

impl std::fmt::Debug for EmergencyKit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmergencyKit")
            .field("account_id", &self.account_id)
            .field("created", &self.created)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Serialize, Type)]
pub struct VaultCreated {
    pub emergency_kit: EmergencyKit,
}

/// Emitted after any lock (command, idle timer, OS sleep). UI drops cached vault data.
#[derive(Debug, Clone, Serialize, Type, Event)]
#[tauri_specta(event_name = "vault://locked")]
pub struct VaultLocked;

#[tauri::command]
#[specta::specta]
pub async fn vault_status(app: AppHandle) -> CommandResult<VaultStatus> {
    command(Step::Vault, async {
        blocking(app, |s| Ok(status(s))).await
    })
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn vault_create(app: AppHandle, password: String) -> CommandResult<VaultCreated> {
    command(Step::Init, async {
        let password = SecretString::from(password);
        let created = blocking(app.clone(), move |s| create(s, &password)).await?;
        crate::sync::after_unlock(&app);
        Ok(created)
    })
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn vault_unlock(
    app: AppHandle,
    password: String,
    secret_key: Option<String>,
) -> CommandResult<()> {
    command(Step::Unlock, async {
        let password = SecretString::from(password);
        let secret_key = secret_key.map(SecretString::from);
        let unlocked = unlock_from(
            app,
            move |s, generation| unlock_at(s, generation, &password, secret_key.as_ref()),
            crate::sync::after_unlock,
        )
        .await;
        at(Step::Unlock, unlocked)
    })
    .await
}

/// Include time queued for a blocking worker, and recheck before starting unlock services.
pub(super) async fn unlock_from<R: Runtime>(
    app: AppHandle<R>,
    attempt: impl FnOnce(&Session, u64) -> CommandResult<()> + Send + 'static,
    start: impl FnOnce(&AppHandle<R>),
) -> CommandResult<()> {
    let generation = app.state::<Session>().generation();
    blocking(app.clone(), move |s| attempt(s, generation)).await?;
    app.state::<Session>()
        .start_unlocked(generation.wrapping_add(1), || start(&app))
}

/// Locked, master password lost: the account's files move to `reset-<time>/` in the data folder
/// (returned) and the app starts again at first run. Nothing is deleted
/// (`docs/product/desktop.md` § Forgot the master password).
#[tauri::command]
#[specta::specta]
pub async fn vault_reset(app: AppHandle) -> CommandResult<String> {
    command(Step::Vault, async {
        let handle = app.clone();
        let moved = blocking(app, reset).await?;
        // The OS keeps the old account's suggestions and suggest key otherwise.
        #[cfg(mobile)]
        crate::mobile::locked::forget(&handle);
        #[cfg(desktop)]
        let _ = handle;
        Ok(moved)
    })
    .await
}

pub(crate) fn reset(s: &Session) -> CommandResult<String> {
    s.reset_locked(|| {
        let moved = rs_pass_vault::set_aside(&s.data_dir, &s.vault_path, crate::item_view::now())?;
        Ok(moved.display().to_string())
    })
}

/// The browser extension hit the secret-access limit; the UI asks for the master password.
#[derive(Debug, Clone, Serialize, Type, Event)]
#[tauri_specta(event_name = "vault://reauth-required")]
pub struct ReauthRequired;

/// Master password re-entry after the secret-access limit (`reauth_required`).
#[tauri::command]
#[specta::specta]
pub async fn vault_reauth(app: AppHandle, password: String) -> CommandResult<()> {
    command(Step::Unlock, async {
        let password = SecretString::from(password);
        blocking(app, move |s| {
            s.verify_password(&password)?;
            s.guard.reset();
            Ok(())
        })
        .await
    })
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn vault_lock(app: AppHandle) -> CommandResult<()> {
    command(Step::Lock, async {
        crate::autolock::lock(&app);
        Ok(())
    })
    .await
}

/// Real input (keys, pointer, wheel, touch) in an app window, throttled by the UI. The only
/// activity the desktop idle fallback counts; other IPC calls, polling included, do not.
#[tauri::command]
#[specta::specta]
#[expect(
    clippy::needless_pass_by_value,
    reason = "Tauri passes managed state by value"
)]
pub fn vault_activity(session: State<'_, Session>) {
    session.touch();
}

pub(crate) fn status(s: &Session) -> VaultStatus {
    if s.is_unlocked() {
        VaultStatus::Unlocked
    } else if s.vault_path.exists() {
        VaultStatus::Locked
    } else {
        VaultStatus::Uninitialized
    }
}

pub(crate) fn create(s: &Session, password: &SecretString) -> CommandResult<VaultCreated> {
    if password.expose_secret().chars().count() < 8 {
        return Err(ErrorCode::InvalidInput.into());
    }
    if let Some(dir) = s.vault_path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| internal(&e))?;
    }
    let (vault, kit) = Vault::create(&s.vault_path, password)?;
    remember_key(s, kit.vault_id, &kit.secret_key);
    super::biometric::password_unlocked(s, kit.vault_id);
    s.biometric.offer(kit.vault_id);
    open_account(s, vault);
    Ok(VaultCreated {
        emergency_kit: EmergencyKit {
            account_id: kit.vault_id.to_string(),
            secret_key: kit.secret_key.to_text().expose_secret().to_owned(),
            created: Some(iso(kit.created)),
        },
    })
}

/// Uses the device-stored Secret Key unless one is typed; a typed key is stored on success.
pub(crate) fn unlock(
    s: &Session,
    password: &SecretString,
    secret_key: Option<&SecretString>,
) -> CommandResult<()> {
    unlock_at(s, s.generation(), password, secret_key)
}

fn unlock_at(
    s: &Session,
    generation: u64,
    password: &SecretString,
    secret_key: Option<&SecretString>,
) -> CommandResult<()> {
    s.check_unlock(generation)?;
    let id = Vault::peek_id(&s.vault_path)?;
    let (key, kek) = match secret_key {
        Some(text) => {
            let key = SecretKey::parse(text.expose_secret())?;
            let kek = Vault::unlock_key(&s.vault_path, password, &key)?;
            (key, kek)
        }
        None => s
            .key_store
            .unlock_stored(&s.vault_path, password)?
            .ok_or(ErrorCode::SecretKeyRequired)?,
    };
    s.ensure_generation(generation)?;
    let account = open_with_key(s, &kek)?;
    s.finish_unlock(generation, account, || {
        if secret_key.is_some() {
            remember_key(s, id, &key);
        }
        super::biometric::password_unlocked(s, id);
    })
}

/// Opens the personal vault's siblings in the data dir with the same KEK. A vault that does
/// not open (another account's, damaged) is skipped and logged, not a lockout.
pub(crate) fn open_account(s: &Session, personal: Vault) {
    s.open(local_account(s, personal));
}

pub(crate) fn local_account(s: &Session, personal: Vault) -> Account {
    let siblings = siblings(s, personal.id());
    let paths: Vec<&Path> = siblings.iter().map(|f| f.path.as_path()).collect();
    let opened = open_all(&paths, personal.kek());
    let mut account = Account::new(personal);
    add_opened(&mut account, opened);
    account
}

/// The personal vault and its siblings, all opened at once with a checked `kek` (unlock): the
/// wait is the slowest vault, not the sum. Siblings fail as in [`open_account`].
///
/// # Errors
/// The personal vault does not open.
pub(crate) fn open_with_key(s: &Session, kek: &Kek) -> rs_pass_vault::Result<Account> {
    let siblings = siblings(s, Vault::peek_id(&s.vault_path)?);
    let paths = std::iter::once((true, s.vault_path.as_path()))
        .chain(siblings.iter().map(|file| (false, file.path.as_path())))
        .collect();
    let mut opened = rs_pass_vault::each_vault(paths, |(anchor, path)| {
        if anchor {
            Vault::unlock_account_anchor(path, kek)
        } else {
            Vault::unlock_with_key(path, kek)
        }
    })
    .into_iter();
    let personal = opened.next().ok_or(rs_pass_vault::Error::Format)??;
    let mut account = Account::new(personal);
    add_opened(&mut account, opened);
    Ok(account)
}

/// Vault files of the data dir other than `personal`.
fn siblings(s: &Session, personal: VaultId) -> Vec<VaultFile> {
    let files = rs_pass_vault::vaults_in(&s.data_dir).unwrap_or_else(|e| {
        let _ = CommandError::caused(ErrorCode::Internal, &e).at(Step::Vault);
        Vec::new()
    });
    files.into_iter().filter(|f| f.id != personal).collect()
}

fn add_opened(
    account: &mut Account,
    opened: impl IntoIterator<Item = rs_pass_vault::Result<Vault>>,
) {
    for opened in opened {
        match opened {
            Ok(vault) => account.add(vault),
            Err(e) => {
                let _ = CommandError::caused(ErrorCode::Internal, &e).at(Step::Unlock);
            }
        }
    }
}

/// [`Vault::unlock_with_key`] for every path, [`rs_pass_vault::VAULTS_AT_ONCE`] at a time;
/// results in order.
fn open_all(paths: &[&Path], kek: &Kek) -> Vec<rs_pass_vault::Result<Vault>> {
    rs_pass_vault::each_vault(paths.to_vec(), |path| Vault::unlock_with_key(path, kek))
}

/// Best effort: without a stored key the user types the Secret Key at each unlock.
/// Failing here must not hide the Emergency Kit or reject correct credentials.
pub(crate) fn remember_key(s: &Session, vault: VaultId, key: &SecretKey) {
    if s.key_store.save(vault, key).is_err() {
        let _ = CommandError::with_cause(ErrorCode::Internal, Cause::named("VAULT", "KEYSTORE"))
            .at(Step::Unlock);
    }
}

#[cfg(test)]
mod unlock_tests;

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use secrecy::SecretString;
    use tauri::Manager;

    use rs_pass_crypto::SecretKey;
    use rs_pass_model::VaultId;
    use rs_pass_vault::SecretKeyStore;

    use super::EmergencyKit;
    use crate::commands::tests::{PASSWORD, login, session};
    use crate::commands::{items, settings, totp, vaults};
    use crate::error::{CommandResult, ErrorCode};
    use crate::item_view::{ItemFilter, ItemInput};
    use crate::state::Session;

    #[test]
    fn unlock_opens_every_sibling_vault_in_file_order() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        let password = SecretString::from(PASSWORD);
        super::create(&s, &password)?;
        // More vaults than open at once.
        for i in 0..=rs_pass_vault::VAULTS_AT_ONCE {
            vaults::add(&s, &format!("Vault {i}"))?;
        }
        s.lock();
        super::unlock(&s, &password, None)?;
        let open: Vec<String> = vaults::list(&s)?.into_iter().map(|v| v.id).collect();
        let files: Vec<String> = rs_pass_vault::vaults_in(&s.data_dir)?
            .into_iter()
            .map(|f| f.id.to_string())
            .filter(|id| *id != open[0])
            .collect();
        assert_eq!(open.len(), rs_pass_vault::VAULTS_AT_ONCE + 2);
        assert_eq!(open[1..], files);
        Ok(())
    }

    /// Desktop idle fallback (`autolock::idle_too_long`): a vault command, such as the icon or
    /// TOTP polling, keeps no vault open; unlock and reported input do.
    #[test]
    fn only_unlock_and_reported_input_count_as_activity() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let app = tauri::test::mock_app();
        app.manage(session(&dir));
        let s = app.state::<Session>();
        let password = SecretString::from(PASSWORD);
        super::create(&s, &password)?;
        let quiet = Duration::from_millis(50);
        let idle_after = |run: &dyn Fn()| {
            std::thread::sleep(quiet);
            run();
            s.since_activity() >= quiet
        };
        assert!(idle_after(&|| {
            let status = super::blocking(app.handle().clone(), |s| Ok(super::status(s)));
            tauri::async_runtime::block_on(status).expect("status");
        }));
        assert!(!idle_after(&|| super::vault_activity(app.state())));
        s.lock();
        assert!(!idle_after(&|| {
            super::unlock(&s, &password, None).expect("unlock");
        }));
        Ok(())
    }

    #[test]
    fn emergency_kit_debug_omits_secret_key() {
        let kit = EmergencyKit {
            account_id: "acct".into(),
            secret_key: "RP1-AAAAA-BBBBB-CCCCC-DDDDD-EEEEEE".into(),
            created: Some("2026-01-01".into()),
        };
        let debug = format!("{kit:?}");
        assert!(!debug.contains("RP1-"), "{debug}");
        assert!(debug.contains("acct"), "{debug}");
    }

    /// OS keychain that refuses writes (denied prompt, locked keychain).
    struct RefusingStore;

    impl SecretKeyStore for RefusingStore {
        fn load(&self, _: VaultId) -> rs_pass_vault::Result<Option<SecretKey>> {
            Ok(None)
        }

        fn save(&self, _: VaultId, _: &SecretKey) -> rs_pass_vault::Result<()> {
            Err(rs_pass_vault::Error::KeyStore("denied".into()))
        }

        fn forget(&self, _: VaultId) -> rs_pass_vault::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn reset_only_while_locked_then_first_run() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        super::create(&s, &SecretString::from(PASSWORD))?;
        assert_eq!(super::reset(&s).unwrap_err().code, ErrorCode::InvalidInput);
        s.lock();
        let moved = super::reset(&s)?;
        assert!(matches!(
            super::status(&s),
            super::VaultStatus::Uninitialized
        ));
        assert!(std::path::Path::new(&moved).join("vault.rspass").exists());
        super::create(&s, &SecretString::from(PASSWORD))?;
        Ok(())
    }

    #[test]
    fn create_shows_kit_when_key_store_refuses() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = Session::with_key_store(dir.path().join("vault.rspass"), Box::new(RefusingStore));
        let password = SecretString::from(PASSWORD);
        let kit = super::create(&s, &password)?.emergency_kit;
        assert!(matches!(super::status(&s), super::VaultStatus::Unlocked));
        s.lock();
        let missing = super::unlock(&s, &password, None).unwrap_err();
        assert_eq!(missing.code, ErrorCode::SecretKeyRequired);
        super::unlock(&s, &password, Some(&SecretString::from(kit.secret_key)))?;
        assert!(matches!(super::status(&s), super::VaultStatus::Unlocked));
        Ok(())
    }

    #[test]
    fn create_unlock_edit_reveal_and_lock() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        let password = SecretString::from(PASSWORD);
        assert!(matches!(
            super::status(&s),
            super::VaultStatus::Uninitialized
        ));
        let kit = super::create(&s, &password)?.emergency_kit;
        assert!(kit.secret_key.starts_with("RP1-"));

        let id = items::create(&s, &login(Some("s3cret")))?;
        let detail = items::get(&s, &id)?;
        assert_eq!(detail.secrets, ["password", "totp"]);
        assert!(
            !serde_json::to_string(&detail)
                .expect("json")
                .contains("s3cret")
        );
        assert_eq!(items::reveal(&s, &id, "password")?.as_str(), "s3cret");
        assert_eq!(totp::code(&s, &id)?.code.len(), 6);

        let renamed = ItemInput {
            title: "GitHub work".to_owned(),
            ..login(None)
        };
        items::update(&s, &id, &renamed)?;
        assert_eq!(items::reveal(&s, &id, "password")?.as_str(), "s3cret");
        assert_eq!(items::history(&s, &id)?.len(), 1);

        let hidden = ItemInput {
            hide_while_locked: Some(true),
            ..login(None)
        };
        items::update(&s, &id, &hidden)?;
        assert!(items::get(&s, &id)?.hide_while_locked);
        items::update(&s, &id, &login(None))?;
        assert!(items::get(&s, &id)?.hide_while_locked, "absent keeps it");
        let shown = ItemInput {
            hide_while_locked: Some(false),
            ..login(None)
        };
        items::update(&s, &id, &shown)?;
        assert!(!items::get(&s, &id)?.hide_while_locked);

        s.lock();
        assert_eq!(
            items::list(&s, &ItemFilter::default())
                .map(|_| ())
                .unwrap_err()
                .code,
            ErrorCode::Locked
        );
        let wrong = super::unlock(&s, &SecretString::from("nope"), None).unwrap_err();
        assert_eq!(wrong.code, ErrorCode::WrongPassword);
        super::unlock(&s, &password, None)?;
        assert_eq!(items::list(&s, &ItemFilter::default())?.len(), 1);
        assert!(settings::current(&s).auto_lock_minutes > 0);
        Ok(())
    }

    #[test]
    fn master_password_reentry_checks_the_real_password() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        let password = SecretString::from(PASSWORD);
        assert_eq!(
            s.verify_password(&password).unwrap_err().code,
            ErrorCode::Locked
        );
        super::create(&s, &password)?;
        let wrong = s.verify_password(&SecretString::from("nope")).unwrap_err();
        assert_eq!(wrong.code, ErrorCode::WrongPassword);
        s.verify_password(&password)
    }
}
