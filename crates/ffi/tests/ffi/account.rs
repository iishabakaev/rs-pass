//! Seal, locked suggestions, fill, passkey assertion, unlock policy.

mod selection;

use std::path::{Path, PathBuf};

use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::pkcs8::DecodePrivateKey as _;
use rs_pass_crypto::{SuggestKey, SymmetricKey as _};
use rs_pass_ffi::{
    CredentialKind, FfiError, LockedAccount, Suggestion, Target, UnlockedAccount,
    biometric_unlock_allowed, biometric_unlock_failed, vault_files,
};
use rs_pass_model::{
    Item, ItemId, ItemKind, Login, Passkey, SecretText, Timestamp, UrlMatch, UrlRule, VaultId,
};
use rs_pass_vault::{FileSecretKeyStore, SecretKeyStore as _, UnlockPolicy, Vault};
use secrecy::SecretString;

use crate::{TestResult, web};

pub(super) fn writer(account: &crate::Account) -> rs_pass_vault::Result<Vault> {
    Vault::unlock_with_key(
        &account.dir.path().join("vault.rspass"),
        &rs_pass_crypto::Kek::from_bytes(&account.kek),
    )
}

pub(super) fn pick(vault: &str, item: &str, username: &str) -> rs_pass_ffi::CredentialSelection {
    rs_pass_ffi::CredentialSelection {
        vault_id: vault.to_owned(),
        item_id: item.to_owned(),
        username: username.to_owned(),
        from_locked: false,
    }
}

pub(super) fn selected(row: &Suggestion) -> rs_pass_ffi::CredentialSelection {
    rs_pass_ffi::CredentialSelection {
        from_locked: row.vault_name.is_none(),
        ..pick(&row.vault_id, &row.item_id, &row.username)
    }
}

const PASSWORD: &str = "correct horse";

struct Fixture {
    dir: tempfile::TempDir,
    vault: VaultId,
    mail: ItemId,
    passkey_item: ItemId,
    passkey: Passkey,
    kek: Vec<u8>,
    suggest: Vec<u8>,
}

impl Fixture {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("vault.rspass");
        let (mut vault, kit) = Vault::create_for_tests(&path, &SecretString::from(PASSWORD))?;
        FileSecretKeyStore::new(dir.path().join("keys")).save(vault.id(), &kit.secret_key)?;
        let mail = login(
            vault.id(),
            "Mail",
            &["https://mail.example.com", "androidapp://com.example.mail"],
            Vec::new(),
        );
        let passkey = new_passkey()?;
        let standalone = login(vault.id(), "Example", &[], vec![passkey.clone()]);
        let (mail_id, passkey_item) = (mail.id, standalone.id);
        vault.put(mail)?;
        vault.put(standalone)?;
        Ok(Self {
            vault: vault.id(),
            kek: vault.kek().to_bytes().to_vec(),
            suggest: SuggestKey::generate()?.to_bytes().to_vec(),
            dir,
            mail: mail_id,
            passkey_item,
            passkey,
        })
    }

    fn data(&self) -> &str {
        self.dir.path().to_str().unwrap_or_default()
    }

    fn unlocked(&self) -> Result<UnlockedAccount, FfiError> {
        UnlockedAccount::with_kek(self.data().into(), self.kek.clone())
    }

    fn locked(&self) -> Result<LockedAccount, FfiError> {
        let account = self.unlocked()?;
        account.seal_locked_index(self.suggest.clone())?;
        drop(account);
        LockedAccount::open(self.data(), self.suggest.clone())
    }
}

fn login(vault: VaultId, title: &str, urls: &[&str], passkeys: Vec<Passkey>) -> Item {
    let standalone = !passkeys.is_empty();
    Item {
        id: ItemId::new_random(),
        vault_id: vault,
        title: title.into(),
        tags: Vec::new(),
        favorite: false,
        notes: None,
        custom: Vec::new(),
        created: Timestamp(1),
        modified: Timestamp(1),
        deleted_at: None,
        attachments: rs_pass_model::Attachments::default(),
        kind: ItemKind::Login(Login {
            urls: urls
                .iter()
                .map(|u| UrlMatch {
                    url: (*u).into(),
                    rule: UrlRule::Domain,
                })
                .collect(),
            username: (!standalone).then(|| "alice".into()),
            password: (!standalone).then(|| SecretText::from("hunter2".to_owned())),
            passkeys,
            ..Login::default()
        }),
    }
}

fn new_passkey() -> Result<Passkey, Box<dyn std::error::Error>> {
    let origin = rs_pass_passkey::origin_of("https://login.example.org")?;
    let options = r#"{"rp":{"id":"example.org","name":"Example"},
        "user":{"id":"dXNlci0x","name":"bob@example.com","displayName":"Bob"},
        "challenge":"Y2hhbGxlbmdl","pubKeyCredParams":[{"type":"public-key","alg":-7}],
        "authenticatorSelection":{"residentKey":"required"}}"#;
    Ok(rs_pass_passkey::create(&origin, options, &[], true, Timestamp(1))?.0)
}

fn app(package: &str) -> Target {
    Target::App {
        package: package.into(),
    }
}

fn kinds(list: &[Suggestion]) -> Vec<(String, CredentialKind)> {
    list.iter().map(|s| (s.title.clone(), s.kind)).collect()
}

#[test]
fn vault_files_lists_the_personal_vault() -> TestResult {
    let fx = Fixture::new()?;
    let files = vault_files(fx.data())?;
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].vault_id, fx.vault.to_string());
    assert!(Path::new(&files[0].path).ends_with("vault.rspass"));
    Ok(())
}

#[test]
fn locked_suggestions_for_web_and_app() -> TestResult {
    let fx = Fixture::new()?;
    let locked = fx.locked()?;
    let mail = locked.suggestions(&web("https://mail.example.com/inbox"));
    assert_eq!(kinds(&mail), [("Mail".into(), CredentialKind::Password)]);
    assert_eq!(mail[0].username, "alice");
    assert_eq!(mail[0].item_id, fx.mail.to_string());
    let passkeys = locked.suggestions(&web("https://login.example.org/"));
    assert_eq!(
        kinds(&passkeys),
        [("Example".into(), CredentialKind::Passkey)]
    );
    assert_eq!(passkeys[0].rp_id, "example.org");
    assert_eq!(passkeys[0].credential_id, fx.passkey.credential_id);
    assert_eq!(
        kinds(&locked.suggestions(&app("com.example.mail"))),
        [("Mail".into(), CredentialKind::Password)]
    );
    assert_eq!(kinds(&locked.suggestions(&app("com.example"))), []);
    assert_eq!(kinds(&locked.suggestions(&web("https://evil.test/"))), []);
    assert_eq!(kinds(&locked.search("mail")).len(), 1);
    Ok(())
}

#[test]
fn identities_cover_login_hosts_and_passkeys() -> TestResult {
    let fx = Fixture::new()?;
    let ids = fx.locked()?.identities();
    let summary: Vec<_> = ids
        .iter()
        .map(|i| (i.kind, i.service.as_str(), i.username.as_str()))
        .collect();
    assert_eq!(summary.len(), 2, "{summary:?}");
    assert!(summary.contains(&(CredentialKind::Password, "mail.example.com", "alice")));
    assert!(summary.contains(&(CredentialKind::Passkey, "example.org", "bob@example.com")));
    Ok(())
}

#[test]
fn wrong_suggest_key_and_removed_index() -> TestResult {
    let fx = Fixture::new()?;
    drop(fx.locked()?);
    let wrong = SuggestKey::generate()?.to_bytes().to_vec();
    let err = LockedAccount::open(fx.data(), wrong).err();
    assert!(matches!(err, Some(FfiError::WrongKey)), "{err:?}");
    assert!(matches!(
        LockedAccount::open(fx.data(), vec![0; 31]).err(),
        Some(FfiError::Invalid { .. })
    ));
    rs_pass_vault::remove_all_locked_indexes(Path::new(fx.data()))?;
    let empty = LockedAccount::open(fx.data(), fx.suggest.clone())?;
    assert_eq!(
        kinds(&empty.suggestions(&web("https://mail.example.com"))),
        []
    );
    Ok(())
}

/// A provider keeps one locked view and reopens it only when a file it was read from changed.
#[test]
fn locked_view_goes_stale_when_its_files_change() -> TestResult {
    let fx = Fixture::new()?;
    let locked = fx.locked()?;
    assert!(!locked.stale());
    let start = std::time::Instant::now();
    assert!(!locked.stale());
    assert_eq!(
        locked.suggestions(&web("https://mail.example.com/")).len(),
        1
    );
    eprintln!(
        "warm request (stale check + suggestions): {:?}",
        start.elapsed()
    );

    let account = fx.unlocked()?;
    account.login_save(
        "https://new.example.com",
        "carol",
        "pw".into(),
        None,
        None,
        None,
    )?;
    assert!(locked.stale(), "item saved");
    let locked = LockedAccount::open(fx.data(), fx.suggest.clone())?;
    assert!(!locked.stale());

    account.seal_locked_index(fx.suggest.clone())?;
    assert!(locked.stale(), "locked index rewritten");
    let locked = LockedAccount::open(fx.data(), fx.suggest.clone())?;
    rs_pass_vault::remove_all_locked_indexes(Path::new(fx.data()))?;
    assert!(locked.stale(), "locked index removed");
    Ok(())
}

#[test]
fn login_only_for_matching_target() -> TestResult {
    let fx = Fixture::new()?;
    let account = fx.unlocked()?;
    let (v, i) = (fx.vault.to_string(), fx.mail.to_string());
    let filled = account.login(&pick(&v, &i, "alice"), &web("https://mail.example.com/"))?;
    assert_eq!(
        (filled.username.as_str(), filled.password.as_str()),
        ("alice", "hunter2")
    );
    assert!(!format!("{filled:?}").contains("hunter2"));
    account.login(&pick(&v, &i, "alice"), &app("com.example.mail"))?;
    for target in [web("https://evil.test/"), app("com.evil")] {
        assert!(matches!(
            account.login(&pick(&v, &i, "alice"), &target),
            Err(FfiError::NoMatch)
        ));
    }
    let unknown = ItemId::new_random().to_string();
    assert!(matches!(
        account.login(
            &pick(&v, &unknown, "alice"),
            &web("https://mail.example.com/")
        ),
        Err(FfiError::NotFound)
    ));
    Ok(())
}

#[test]
fn password_picker_shows_favorites_and_last_five_logins_without_a_site_match() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("vault.rspass");
    let (mut vault, _) = Vault::create_for_tests(&path, &SecretString::from(PASSWORD))?;
    for n in 1..=6 {
        let mut item = login(
            vault.id(),
            &format!("Mail {n}"),
            &["https://example.com"],
            vec![],
        );
        item.favorite = n == 1;
        let id = item.id;
        vault.put(item)?;
        vault.mark_used(id, Timestamp(n))?;
    }
    let kek = vault.kek().to_bytes().to_vec();
    drop(vault);
    let account = UnlockedAccount::with_kek(dir.path().to_str().unwrap_or_default().into(), kek)?;
    assert_eq!(kinds(&account.suggestions(&web("https://other.test"))?), []);
    let picker = account.password_picker("")?;
    assert_eq!(
        kinds(&picker.favorites),
        [("Mail 1".into(), CredentialKind::Password)]
    );
    let recent: Vec<_> = picker.recent.iter().map(|s| s.title.as_str()).collect();
    assert_eq!(recent, ["Mail 6", "Mail 5", "Mail 4", "Mail 3", "Mail 2"]);
    Ok(())
}

#[test]
fn password_picker_requires_the_confirmed_origin_and_never_adds_the_site() -> TestResult {
    let fx = Fixture::new()?;
    let account = fx.unlocked()?;
    let results = account.password_picker("example")?.results;
    assert_eq!(kinds(&results), [("Mail".into(), CredentialKind::Password)]);
    let (v, i) = (&results[0].vault_id, &results[0].item_id);
    assert_eq!(
        account.password_destination(&pick(v, i, "alice"), &web("https://mail.example.com"))?,
        None
    );
    let target = web("https://Other.test:8443/path?q=secret");
    let origin = account
        .password_destination(&pick(v, i, "alice"), &target)?
        .ok_or("missing warning")?;
    assert_eq!(origin, "https://other.test:8443");
    for wrong in [
        web("https://other.test"),
        web("https://different.test:8443"),
        app("com.other"),
    ] {
        assert!(matches!(
            account.confirmed_password(&pick(v, i, "alice"), &wrong, &origin),
            Err(FfiError::NoMatch)
        ));
    }
    assert!(matches!(
        account.password_destination(&pick(v, i, "alice"), &web("http://other.test")),
        Err(FfiError::NoMatch)
    ));
    assert_eq!(kinds(&account.password_picker("")?.recent), []);
    let login = account.confirmed_password(&pick(v, i, "alice"), &target, &origin)?;
    assert!(
        account
            .passkey_upgrade(super::passkey::creation("example.com", "alice"), v, i)
            .is_err()
    );
    assert_eq!(login.username, "alice");
    drop(account);
    let reopened = fx.unlocked()?;
    assert_eq!(
        kinds(&reopened.password_picker("")?.recent),
        kinds(&results)
    );
    assert!(matches!(
        reopened.login(&pick(v, i, "alice"), &target),
        Err(FfiError::NoMatch)
    ));
    Ok(())
}

#[test]
fn password_picker_refuses_a_login_trashed_while_confirming() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("vault.rspass");
    let (mut app, _) = Vault::create_for_tests(&path, &SecretString::from(PASSWORD))?;
    let item = login(app.id(), "Mail", &["https://mail.example.com"], vec![]);
    let id = item.id;
    app.put(item)?;
    let account = UnlockedAccount::with_kek(
        dir.path().to_str().unwrap_or_default().into(),
        app.kek().to_bytes().to_vec(),
    )?;
    let target = web("https://other.test");
    let (v, i) = (app.id().to_string(), id.to_string());
    let origin = account
        .password_destination(&pick(&v, &i, "alice"), &target)?
        .ok_or("missing warning")?;
    app.trash(id)?;
    assert!(matches!(
        account.confirmed_password(&pick(&v, &i, "alice"), &target, &origin),
        Err(FfiError::NoMatch)
    ));
    Ok(())
}

#[test]
fn password_unlock_uses_stored_secret_key() -> TestResult {
    let fx = Fixture::new()?;
    let keys: PathBuf = fx.dir.path().join("keys");
    let keys = keys.to_string_lossy().into_owned();
    let account = UnlockedAccount::with_password(fx.data().into(), keys.clone(), PASSWORD.into())?;
    account.login(
        &pick(&fx.vault.to_string(), &fx.mail.to_string(), "alice"),
        &web("https://mail.example.com/"),
    )?;
    let err = UnlockedAccount::with_password(fx.data().into(), keys, "wrong".into()).err();
    assert!(matches!(err, Some(FfiError::WrongKey)), "{err:?}");
    let err = UnlockedAccount::with_kek(fx.data().into(), vec![7; 32]).err();
    assert!(matches!(err, Some(FfiError::WrongKey)), "{err:?}");
    Ok(())
}

#[test]
fn passkey_assertion_verifies_with_stored_public_key() -> TestResult {
    let fx = Fixture::new()?;
    let account = fx.unlocked()?;
    let (v, i) = (fx.vault.to_string(), fx.passkey_item.to_string());
    let hash = [9u8; 32];
    let id = fx.passkey.credential_id.clone();
    let out = account.passkey_assertion(
        &pick(&v, &i, &fx.passkey.user_name),
        id.clone(),
        "example.org",
        hash.to_vec(),
        true,
    )?;
    assert_eq!(out.credential_id, id);
    assert_eq!(out.user_handle, b"user-1");
    let secret = p256::SecretKey::from_pkcs8_der(fx.passkey.private_key.expose())?;
    let key = VerifyingKey::from(secret.public_key());
    let mut signed = out.authenticator_data.clone();
    signed.extend_from_slice(&hash);
    key.verify(&signed, &Signature::from_der(&out.signature)?)?;
    assert!(matches!(
        account.passkey_assertion(
            &pick(&v, &i, &fx.passkey.user_name),
            id.clone(),
            "other.com",
            hash.to_vec(),
            true
        ),
        Err(FfiError::NotFound)
    ));
    assert!(matches!(
        account.passkey_assertion(
            &pick(&v, &i, &fx.passkey.user_name),
            b"nope".to_vec(),
            "example.org",
            hash.to_vec(),
            true
        ),
        Err(FfiError::NotFound)
    ));
    assert!(matches!(
        account.passkey_assertion(
            &pick(&v, &i, &fx.passkey.user_name),
            id,
            "example.org",
            hash[..16].to_vec(),
            true
        ),
        Err(FfiError::Invalid { .. })
    ));
    Ok(())
}

#[test]
fn unlocked_suggestions_match_locked_ones() -> TestResult {
    let fx = Fixture::new()?;
    let locked = fx.locked()?;
    let unlocked = fx.unlocked()?;
    for target in [
        web("https://mail.example.com/inbox"),
        web("https://login.example.org/"),
        app("com.example.mail"),
        web("https://evil.test/"),
    ] {
        assert_eq!(
            kinds(&unlocked.suggestions(&target)?),
            kinds(&locked.suggestions(&target))
        );
    }
    assert_eq!(
        kinds(&unlocked.suggestions(&app("com.example.mail"))?).len(),
        1
    );
    assert_eq!(
        kinds(&unlocked.search("mail")?),
        kinds(&locked.search("mail"))
    );
    assert_eq!(kinds(&unlocked.search("example")?).len(), 2);
    Ok(())
}

const DAY_MS: i64 = 24 * 60 * 60 * 1000;

fn now_ms() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis()),
    )
    .unwrap_or(i64::MAX)
}

/// The app turned biometric unlock on `days` ago and was not unlocked since.
fn biometrics_on(fx: &Fixture, days: i64) -> TestResult {
    let at = now_ms() - days * DAY_MS;
    UnlockPolicy::new(fx.dir.path()).update(|p| p.turn_on(fx.vault, at))?;
    Ok(())
}

#[test]
fn the_extension_follows_the_apps_policy_and_its_unlocks_count() -> TestResult {
    let fx = Fixture::new()?;
    let vault = fx.vault.to_string();
    assert!(
        !biometric_unlock_allowed(fx.data(), &vault)?,
        "off in the app"
    );
    biometrics_on(&fx, 13)?;
    assert!(biometric_unlock_allowed(fx.data(), &vault)?);

    // A biometric unlock in the extension restarts the 14 days for app and extension.
    drop(fx.unlocked()?);
    let state = UnlockPolicy::new(fx.dir.path()).read()?;
    let v = state.vaults[&vault];
    assert!(now_ms() - v.last_unlock_ms < DAY_MS);
    assert!(
        now_ms() - v.last_password_ms.unwrap_or(0) >= 13 * DAY_MS,
        "not a password unlock"
    );

    biometrics_on(&fx, 14)?;
    assert!(
        !biometric_unlock_allowed(fx.data(), &vault)?,
        "14 days without unlock"
    );
    Ok(())
}

#[test]
fn the_extension_honours_the_password_reminder() -> TestResult {
    let fx = Fixture::new()?;
    let vault = fx.vault.to_string();
    biometrics_on(&fx, 8)?;
    UnlockPolicy::new(fx.dir.path()).update(|p| p.reminder_days = 7)?;
    drop(fx.unlocked()?);
    assert!(
        !biometric_unlock_allowed(fx.data(), &vault)?,
        "8 days since the password"
    );

    // The Android unlock activity's master password resets it.
    let keys = fx.dir.path().join("keys").to_string_lossy().into_owned();
    drop(UnlockedAccount::with_password(
        fx.data().into(),
        keys,
        PASSWORD.into(),
    )?);
    assert!(biometric_unlock_allowed(fx.data(), &vault)?);
    Ok(())
}

#[test]
fn failures_in_the_extension_count_toward_the_apps_limit() -> TestResult {
    let fx = Fixture::new()?;
    let vault = fx.vault.to_string();
    biometrics_on(&fx, 0)?;
    UnlockPolicy::new(fx.dir.path()).update(|p| {
        for _ in 1..rs_pass_vault::MAX_FAILURES {
            p.failed(fx.vault); // in the app
        }
    })?;
    assert!(biometric_unlock_allowed(fx.data(), &vault)?);
    biometric_unlock_failed(fx.data(), &vault)?;
    assert!(
        !biometric_unlock_allowed(fx.data(), &vault)?,
        "the extension's failure was the 5th"
    );
    Ok(())
}
