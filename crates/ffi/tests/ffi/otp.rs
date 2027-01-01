//! One-time codes of matching logins.

mod choices;

use super::account::{pick, selected, writer};
use crate::{Account, TestResult, login, web};
use rs_pass_ffi::{CredentialKind, FfiError, Target};
use rs_pass_model::{ItemKind, SecretText, UrlRule};

const URI: &str = "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example";

fn with_totp() -> Result<(Account, String), Box<dyn std::error::Error>> {
    let mut item = login("Example", "https://example.com", "alice", "pw1");
    if let ItemKind::Login(l) = &mut item.kind {
        l.totp = Some(SecretText::from(URI.to_owned()));
    }
    let id = item.id.to_string();
    let plain = login("Plain", "https://example.com", "bob", "pw2");
    Ok((Account::with(vec![item, plain])?, id))
}

#[test]
fn suggestions_list_only_matching_logins_with_a_totp() -> TestResult {
    let (account, id) = with_totp()?;
    let unlocked = account.unlocked()?;
    let list = unlocked.one_time_code_suggestions(&web("https://login.example.com/"))?;
    let got: Vec<_> = list.iter().map(|s| (s.item_id.as_str(), s.kind)).collect();
    assert_eq!(got, [(id.as_str(), CredentialKind::OneTimeCode)]);
    let other = unlocked.one_time_code_suggestions(&web("https://other.test/"))?;
    assert_eq!(other, []);
    Ok(())
}

#[test]
fn code_only_for_a_matching_login_with_a_totp() -> TestResult {
    let (account, id) = with_totp()?;
    let unlocked = account.unlocked()?;
    let vault = rs_pass_ffi::vault_files(account.data())?[0]
        .vault_id
        .clone();
    let code = unlocked.one_time_code(
        &pick(&vault, &id, "alice"),
        &web("https://example.com/login"),
    )?;
    assert_eq!(code.code.len(), 6);
    assert!(code.code.chars().all(|c| c.is_ascii_digit()));
    assert!((1..=30).contains(&code.remaining_secs));
    assert!(!format!("{code:?}").contains(&code.code));
    assert!(matches!(
        unlocked.one_time_code(&pick(&vault, &id, "alice"), &web("https://evil.test/")),
        Err(FfiError::NoMatch)
    ));
    let plain = unlocked
        .suggestions(&web("https://example.com/"))?
        .into_iter()
        .find(|s| s.title == "Plain")
        .ok_or("plain")?;
    assert!(matches!(
        unlocked.one_time_code(&selected(&plain), &web("https://example.com/")),
        Err(FfiError::NotFound)
    ));
    Ok(())
}

#[test]
fn hotp_logins_keep_password_fill_without_time_code_suggestions_or_consumption() -> TestResult {
    let uri = "otpauth://hotp/Example:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=7";
    let mut item = login("HOTP", "https://example.com", "alice", "pw1");
    if let ItemKind::Login(login) = &mut item.kind {
        login.totp = Some(SecretText::from(uri.to_owned()));
    }
    let id = item.id.to_string();
    let account = Account::with(vec![item])?;
    let unlocked = account.unlocked()?;
    let target = web("https://example.com/login");
    assert_eq!(unlocked.one_time_code_suggestions(&target)?, []);
    let suggestions = unlocked.suggestions(&target)?;
    assert_eq!(suggestions.len(), 1);
    assert_eq!(suggestions[0].item_id, id);
    assert_eq!(suggestions[0].kind, CredentialKind::Password);
    let vault = &suggestions[0].vault_id;
    let filled = unlocked.login(&pick(vault, &id, "alice"), &target)?;
    assert_eq!(filled.username, "alice");
    assert_eq!(filled.password, "pw1");
    assert!(matches!(
        unlocked.one_time_code(&pick(vault, &id, "alice"), &target),
        Err(FfiError::Invalid { .. })
    ));
    let ItemKind::Login(stored) = account.item(&id)?.kind else {
        return Err("login".into());
    };
    assert_eq!(stored.totp.as_ref().map(SecretText::expose), Some(uri));
    Ok(())
}

const HOTP: &str = "otpauth://hotp/Example:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=7";

fn hotp_login() -> rs_pass_model::Item {
    let mut item = login("HOTP", "https://example.com", "alice", "pw1");
    if let ItemKind::Login(login) = &mut item.kind {
        login.totp = Some(SecretText::from(HOTP.to_owned()));
    }
    item
}

fn login_uri(item: &rs_pass_model::Item) -> &str {
    let ItemKind::Login(login) = &item.kind else {
        panic!("login fixture");
    };
    login.totp.as_ref().expect("OTP field").expose()
}

#[test]
fn native_hotp_action_is_separate_from_passive_reads_and_persists_before_return() -> TestResult {
    let hotp = hotp_login();
    let id = hotp.id.to_string();
    let mut totp = login("TOTP", "https://example.com", "bob", "pw2");
    if let ItemKind::Login(login) = &mut totp.kind {
        login.totp = Some(SecretText::from(URI.to_owned()));
    }
    let totp_id = totp.id.to_string();
    let account = Account::with(vec![hotp, totp])?;
    let unlocked = account.unlocked()?;
    let target = web("https://example.com/login");
    let list = unlocked.counter_code_suggestions(&target)?;
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].item_id, id);
    assert_eq!(list[0].kind, CredentialKind::CounterCode);
    let vault = &list[0].vault_id;
    let passive = unlocked.one_time_code_suggestions(&target)?;
    assert_eq!(passive.len(), 1);
    assert_eq!(passive[0].item_id, totp_id);
    assert_eq!(
        unlocked
            .login(&pick(vault, &id, "alice"), &target)?
            .password,
        "pw1"
    );
    assert!(
        unlocked
            .one_time_code(&pick(vault, &id, "alice"), &target)
            .is_err()
    );
    assert_eq!(login_uri(&account.item(&id)?), HOTP);
    let code = unlocked.consume_login_hotp(vault, &id, &target)?;
    assert_eq!(code.code, "162583");
    assert!(!format!("{code:?}").contains(&code.code));
    assert!(login_uri(&account.item(&id)?).ends_with("counter=8"));
    let reopened = account.unlocked()?;
    assert_eq!(
        reopened.consume_login_hotp(vault, &id, &target)?.code,
        "399871"
    );
    assert!(login_uri(&account.item(&id)?).ends_with("counter=9"));
    Ok(())
}

#[test]
fn native_web_and_android_hotp_fills_share_transferred_authority() -> TestResult {
    let a = tempfile::tempdir()?;
    let b = tempfile::tempdir()?;
    let folder = tempfile::tempdir()?;
    let password = secrecy::SecretString::from("pw");
    let (mut owner, kit) =
        rs_pass_vault::Vault::create_for_tests(&a.path().join("vault.rspass"), &password)?;
    let mut item = hotp_login();
    if let ItemKind::Login(login) = &mut item.kind {
        login.urls.push(rs_pass_model::UrlMatch {
            url: "androidapp://com.example.app".into(),
            rule: UrlRule::Exact,
        });
    }
    item.custom.push(choices::custom());
    let item_id = item.id;
    owner.put(item)?;
    owner.sync_attach(folder.path())?;
    owner.sync_now()?;
    let mut peer = rs_pass_vault::Vault::join(
        folder.path(),
        &b.path().join("vault.rspass"),
        &password,
        &kit.secret_key,
    )?;
    owner.sync_now()?;
    let peer_id = peer
        .devices()?
        .into_iter()
        .find(|device| device.current)
        .ok_or("peer")?
        .id;
    let kek = owner.kek().to_bytes();
    let owner_ffi =
        rs_pass_ffi::UnlockedAccount::with_kek(a.path().display().to_string(), kek.to_vec())?;
    let peer_ffi =
        rs_pass_ffi::UnlockedAccount::with_kek(b.path().display().to_string(), kek.to_vec())?;
    let vault = owner.id().to_string();
    let id = item_id.to_string();
    let web_target = web("https://example.com/");
    let app_target = app("com.example.app");
    let chosen = owner_ffi.counter_code_suggestions(&web_target)?;
    let manual = owner_ffi.other_counter_codes(&web_target)?;
    assert_eq!(manual.len(), 1);
    assert_eq!(
        owner_ffi
            .consume_counter_code(&chosen[0], &web_target)?
            .code,
        "162583"
    );
    owner.transfer_hotp(item_id, peer_id)?;
    for (device, target) in [(&owner_ffi, &web_target), (&peer_ffi, &app_target)] {
        assert_eq!(device.counter_code_suggestions(target)?, []);
        assert_eq!(device.other_counter_codes(target)?, []);
        assert!(matches!(
            device.consume_login_hotp(&vault, &id, target),
            Err(FfiError::Storage { .. })
        ));
    }
    assert!(
        owner_ffi
            .consume_counter_code(&chosen[0], &web_target)
            .is_err()
    );
    assert!(
        owner_ffi
            .consume_counter_code(&manual[0], &web_target)
            .is_err()
    );
    assert_eq!(owner.human_activity()?.len(), 1);
    owner.sync_now()?;
    peer.sync_now()?;
    assert_eq!(peer_ffi.other_counter_codes(&app_target)?.len(), 1);
    assert_eq!(owner_ffi.other_counter_codes(&web_target)?, []);
    assert_eq!(peer_ffi.counter_code_suggestions(&app_target)?.len(), 1);
    assert_eq!(owner_ffi.counter_code_suggestions(&web_target)?, []);
    assert_eq!(
        peer_ffi.consume_login_hotp(&vault, &id, &app_target)?.code,
        "399871"
    );
    assert!(
        owner_ffi
            .consume_login_hotp(&vault, &id, &web_target)
            .is_err()
    );
    Ok(())
}

#[test]
fn stale_native_hotp_selection_rechecks_destination_and_type_without_fallback() -> TestResult {
    let hotp = hotp_login();
    let id = hotp.id.to_string();
    let account = Account::with(vec![hotp])?;
    let stale = account.unlocked()?;
    let target = web("https://example.com/login");
    let selected = stale.counter_code_suggestions(&target)?;
    let vault_id = &selected[0].vault_id;
    let mut writer = writer(&account)?;
    let item_id = id.parse()?;
    let mut changed = writer.get(item_id)?;
    if let ItemKind::Login(login) = &mut changed.kind {
        login.urls[0].url = "https://other.test".into();
    }
    writer.put(changed)?;
    let before = writer.history(item_id)?.len();
    assert!(matches!(
        stale.consume_login_hotp(vault_id, &id, &target),
        Err(FfiError::NoMatch)
    ));
    assert_eq!(login_uri(&account.item(&id)?), HOTP);
    assert_eq!(writer.history(item_id)?.len(), before);
    let other = web("https://other.test/login");
    assert_eq!(
        stale.consume_login_hotp(vault_id, &id, &other)?.code,
        "162583"
    );
    let mut changed = writer.get(item_id)?;
    if let ItemKind::Login(login) = &mut changed.kind {
        login.totp = Some(SecretText::from(URI.to_owned()));
    }
    writer.put(changed)?;
    let before = writer.history(item_id)?.len();
    assert!(stale.consume_login_hotp(vault_id, &id, &other).is_err());
    assert_eq!(login_uri(&account.item(&id)?), URI);
    assert_eq!(writer.history(item_id)?.len(), before);
    writer.trash(item_id)?;
    assert!(matches!(
        stale.consume_login_hotp(vault_id, &id, &other),
        Err(FfiError::NotFound)
    ));
    Ok(())
}

#[test]
fn android_hotp_list_is_passive_and_explicit_consumption_persists() -> TestResult {
    let mut item = hotp_login();
    if let ItemKind::Login(login) = &mut item.kind {
        login.urls[0].url = "androidapp://com.example.app".into();
    }
    let id = item.id.to_string();
    let account = Account::with(vec![item])?;
    let unlocked = account.unlocked()?;
    let target = app("com.example.app");
    let list = unlocked.counter_code_suggestions(&target)?;
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].item_id, id);
    assert_eq!(list[0].kind, CredentialKind::CounterCode);
    assert_eq!(list[0].title, "HOTP");
    assert_eq!(list[0].username, "alice");
    let vault = &list[0].vault_id;
    assert_eq!(unlocked.one_time_code_suggestions(&target)?, []);
    assert!(
        unlocked
            .one_time_code(&pick(vault, &id, "alice"), &target)
            .is_err()
    );
    assert_eq!(
        unlocked
            .login(&pick(vault, &id, "alice"), &target)?
            .password,
        "pw1"
    );
    assert_eq!(login_uri(&account.item(&id)?), HOTP);
    assert_eq!(
        unlocked.consume_login_hotp(vault, &id, &target)?.code,
        "162583"
    );
    assert!(login_uri(&account.item(&id)?).ends_with("counter=8"));
    assert_eq!(
        account
            .unlocked()?
            .consume_login_hotp(vault, &id, &target)?
            .code,
        "399871"
    );
    assert!(login_uri(&account.item(&id)?).ends_with("counter=9"));
    Ok(())
}

#[test]
fn stale_android_hotp_selection_rechecks_package_and_rules_before_commit() -> TestResult {
    let mut item = hotp_login();
    if let ItemKind::Login(login) = &mut item.kind {
        login.urls[0].url = "androidapp://com.example.app".into();
    }
    let id = item.id.to_string();
    let account = Account::with(vec![item])?;
    let stale = account.unlocked()?;
    let target = app("com.example.app");
    let selected = stale.counter_code_suggestions(&target)?;
    let vault = &selected[0].vault_id;
    let mut writer = writer(&account)?;
    let item_id = id.parse()?;
    for (url, rule) in [
        ("androidapp://com.example.app.other", UrlRule::Exact),
        ("androidapp://com.example.APP", UrlRule::Exact),
        ("https://com.example.app", UrlRule::Domain),
        ("androidapp://com.example.app", UrlRule::Regex),
        ("androidapp://com.example.app", UrlRule::Never),
    ] {
        let mut changed = writer.get(item_id)?;
        if let ItemKind::Login(login) = &mut changed.kind {
            login.urls[0].url = url.into();
            login.urls[0].rule = rule;
        }
        writer.put(changed)?;
        let history = writer.history(item_id)?.len();
        assert!(matches!(
            stale.consume_login_hotp(vault, &id, &target),
            Err(FfiError::NoMatch)
        ));
        assert_eq!(login_uri(&account.item(&id)?), HOTP);
        assert_eq!(writer.history(item_id)?.len(), history);
    }
    let mut restored = writer.get(item_id)?;
    if let ItemKind::Login(login) = &mut restored.kind {
        login.urls[0].rule = UrlRule::Exact;
    }
    writer.put(restored)?;
    assert_eq!(
        stale.consume_login_hotp(vault, &id, &target)?.code,
        "162583"
    );
    Ok(())
}

fn app(package: &str) -> Target {
    Target::App {
        package: package.into(),
    }
}

#[test]
fn native_hotp_consumers_serialize_across_independent_unlocked_accounts() -> TestResult {
    use std::sync::{Arc, Barrier};

    let hotp = hotp_login();
    let id = hotp.id.to_string();
    let account = Account::with(vec![hotp])?;
    let first = account.unlocked()?;
    let second = account.unlocked()?;
    let target = web("https://example.com/login");
    let selected = first.counter_code_suggestions(&target)?;
    let vault = selected[0].vault_id.clone();
    let app = rs_pass_ffi::Target::App {
        package: "com.example.app".into(),
    };
    assert_eq!(first.counter_code_suggestions(&app)?, []);
    assert!(matches!(
        first.consume_login_hotp(&vault, &id, &app),
        Err(FfiError::NoMatch)
    ));
    let barrier = Arc::new(Barrier::new(2));
    let run = |account: rs_pass_ffi::UnlockedAccount, barrier: Arc<Barrier>| {
        let (vault, id, target) = (vault.clone(), id.clone(), target.clone());
        std::thread::spawn(move || {
            barrier.wait();
            account.consume_login_hotp(&vault, &id, &target)
        })
    };
    let one = run(first, Arc::clone(&barrier));
    let two = run(second, barrier);
    let mut codes = [
        one.join().map_err(|_| "first consumer")??.code,
        two.join().map_err(|_| "second consumer")??.code,
    ];
    codes.sort();
    assert_eq!(codes, ["162583", "399871"]);
    assert!(login_uri(&account.item(&id)?).ends_with("counter=9"));
    Ok(())
}

#[test]
fn quicktype_time_code_rechecks_the_current_signed_login_and_visibility() -> TestResult {
    use rs_pass_model::UrlMatch;
    let (account, id) = with_totp()?;
    let mut vault = writer(&account)?;
    let vault_id = vault.id().to_string();
    let item_id = id.parse()?;
    let mut entry = vault.get(item_id)?;
    let ItemKind::Login(l) = &mut entry.kind else {
        return Err("login".into());
    };
    for (raw, rule) in [
        ("https://example.com/path", UrlRule::Host),
        ("https://only.test/path", UrlRule::Exact),
        ("https://port.test:8080", UrlRule::Host),
        ("androidapp://app", UrlRule::Domain),
        ("https://unused.test", UrlRule::Never),
    ] {
        l.urls.push(UrlMatch {
            url: raw.into(),
            rule,
        });
    }
    vault.put(entry)?;
    let ids = vault.quicktype_code_identities()?;
    assert_eq!(ids.len(), 1);
    assert_eq!(
        (ids[0].item, ids[0].domain.as_str(), ids[0].label.as_str()),
        (item_id, "example.com", "alice")
    );
    let reader = account.unlocked()?;
    assert_eq!(
        reader
            .quicktype_code(&pick(&vault_id, &id, "alice"), "example.com")?
            .code
            .len(),
        6
    );
    for wrong in [
        "only.test",
        "port.test",
        "unused.test",
        "app",
        "example.com.evil",
    ] {
        assert!(matches!(
            reader.quicktype_code(&pick(&vault_id, &id, "alice"), wrong),
            Err(FfiError::NoMatch)
        ));
    }
    vault.set_suggest_while_locked(false)?;
    assert!(vault.quicktype_code_identities()?.is_empty());
    assert!(
        reader
            .quicktype_code(&pick(&vault_id, &id, "alice"), "example.com")
            .is_err()
    );
    vault.set_suggest_while_locked(true)?;
    for (hidden, uri) in [(true, URI), (false, HOTP), (false, "malformed")] {
        let mut entry = vault.get(item_id)?;
        let ItemKind::Login(l) = &mut entry.kind else {
            return Err("login".into());
        };
        l.hide_while_locked = hidden;
        l.totp = Some(SecretText::from(uri.to_owned()));
        vault.put(entry)?;
        assert!(vault.quicktype_code_identities()?.is_empty());
        assert!(
            reader
                .quicktype_code(&pick(&vault_id, &id, "alice"), "example.com")
                .is_err()
        );
        assert_eq!(login_uri(&account.item(&id)?), uri);
    }
    Ok(())
}

#[test]
fn totp_rejects_a_moved_or_trashed_login_before_recording_a_fill() -> TestResult {
    for (url, target) in [
        ("https://example.com", web("https://example.com")),
        ("androidapp://com.example.app", app("com.example.app")),
    ] {
        let mut item = login("OTP", url, "alice", "pw");
        let ItemKind::Login(l) = &mut item.kind else {
            return Err("login".into());
        };
        l.totp = Some(SecretText::from(URI.to_owned()));
        let id = item.id;
        let account = Account::with(vec![item])?;
        let mut editor = writer(&account)?;
        let provider = account.unlocked()?;
        let rows = provider.one_time_code_suggestions(&target)?;
        let pick = &rows[0];
        let issue = || provider.one_time_code(&selected(pick), &target);
        assert_eq!(editor.human_activity()?, []);
        issue()?;
        let before = editor.human_activity()?.len();
        assert_eq!(before, 1);
        let original = editor.get(id)?;
        let mut changed = original.clone();
        let ItemKind::Login(l) = &mut changed.kind else {
            return Err("login".into());
        };
        l.urls[0].url = "https://other.test".into();
        editor.put(changed)?;
        assert!(matches!(issue(), Err(FfiError::NoMatch)));
        editor.put(original)?;
        editor.trash(id)?;
        assert!(issue().is_err());
        assert_eq!(editor.human_activity()?.len(), before);
    }
    Ok(())
}
