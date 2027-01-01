use super::super::passkey::creation;
use super::{Fixture, TestResult, app, pick, selected, web, writer};
use crate::{Account, login};
use rs_pass_ffi::{CredentialKind, FfiError};
use rs_pass_model::{ItemKind, SecretText, UrlMatch, UrlRule};
use rs_pass_vault::{ActivityAction, Vault, travel};

#[test]
fn listing_and_cancel_leave_recent_logins_and_activity_unchanged() -> TestResult {
    let account = Account::with(
        ["A", "B", "C"]
            .into_iter()
            .map(|name| login(name, "https://shop.test", name, "pw"))
            .collect(),
    )?;
    let db = writer(&account)?;
    let target = web("https://shop.test");
    let provider = account.unlocked()?;
    let rows = provider.suggestions(&target)?;
    assert_eq!(rows.len(), 3);
    assert_eq!(provider.password_picker("shop")?.results.len(), 3);
    assert_eq!(provider.password_picker("")?.recent, []);
    assert_eq!(db.human_activity()?, []);
    let b = rows.iter().find(|row| row.username == "B").ok_or("B")?;
    let choice = selected(b);
    assert_eq!(provider.login(&choice, &target)?.username, "B");
    let events = db.human_activity()?;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].action, ActivityAction::Filled);
    assert_eq!(events[0].item.to_string(), choice.item_id);
    assert_eq!(
        provider.password_picker("")?.recent,
        std::slice::from_ref(b)
    );
    Ok(())
}

#[test]
fn password_name_and_passkey_remain_separate_through_an_upgrade() -> TestResult {
    let account = Account::with(vec![])?;
    let mut db = writer(&account)?;
    let target = web("https://shop.test");
    let provider = account.unlocked()?;
    let request = || creation("shop.test", "Ann");
    let key = provider.passkey_create(request(), None, None)?;
    let entries = provider.suggestions(&target)?;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].kind, CredentialKind::Passkey);
    assert_eq!(provider.password_picker("shop")?.results, []);
    let sel = selected(&entries[0]);
    assert!(provider.login(&sel, &target).is_err());
    assert_eq!(db.human_activity()?, []);
    let names = provider.username_suggestions(&target)?;
    assert_eq!(names[0].kind, CredentialKind::Username);
    assert_eq!(provider.username(&selected(&names[0]), &target)?, "Ann");
    assert_eq!(provider.password_picker("")?.recent, []);
    assert!(
        provider
            .passkey_upgrade(request(), &sel.vault_id, &sel.item_id)
            .is_err()
    );
    let wrong = pick(&sel.vault_id, &sel.item_id, "Bob");
    assert!(
        provider
            .passkey_assertion(
                &wrong,
                key.credential_id.clone(),
                "shop.test",
                vec![2; 32],
                true
            )
            .is_err()
    );
    assert_eq!(db.human_activity()?.len(), 1);
    provider.passkey_assertion(&sel, key.credential_id, "shop.test", vec![2; 32], true)?;
    assert_eq!(db.human_activity()?.len(), 2);
    db.set_login_password(sel.item_id.parse()?, "https://shop.test", "Ann", "pw")?;
    let kinds: Vec<_> = provider
        .suggestions(&target)?
        .into_iter()
        .map(|s| s.kind)
        .collect();
    assert!(kinds.contains(&CredentialKind::Password));
    assert!(kinds.contains(&CredentialKind::Passkey));
    assert_eq!(provider.login(&sel, &target)?.password, "pw");
    assert!(
        provider
            .passkey_upgrade(request(), &sel.vault_id, &sel.item_id)
            .is_err()
    );
    Ok(())
}

#[test]
fn an_override_cancels_the_previous_matching_fill_and_never_grants_an_upgrade() -> TestResult {
    let item = login("Site", "https://shop.test", "Ann", "pw");
    let account = Account::with(vec![item])?;
    let provider = account.unlocked()?;
    let target = web("https://shop.test");
    let other = web("https://other.test/");
    let sel = selected(&provider.suggestions(&target)?[0]);
    provider.login(&sel, &target)?;
    let origin = provider
        .password_destination(&sel, &other)?
        .ok_or("missing origin")?;
    provider.confirmed_password(&sel, &other, &origin)?;
    assert!(matches!(
        provider.passkey_upgrade(creation("shop.test", "Ann"), &sel.vault_id, &sel.item_id),
        Err(FfiError::NoMatch)
    ));
    assert!(writer(&account)?.active_passkey_items(None)?.is_empty());
    Ok(())
}

#[test]
fn quicktype_refresh_uses_live_visible_credentials_and_passkey_handles_without_a_url() -> TestResult
{
    let account = Account::with(vec![])?;
    let provider = account.unlocked()?;
    let mut db = writer(&account)?;
    let other = account.unlocked()?;
    let key = other.passkey_create(creation("shop.test", "Ann"), None, None)?;
    let mut login = db.active_passkey_items(None)?.pop().ok_or("missing")?;
    let id = login.id;
    let check = || -> TestResult {
        let identities = provider.identities()?;
        assert_eq!(identities.len(), 1);
        let row = &identities[0];
        assert_eq!(row.kind, CredentialKind::Passkey);
        assert_eq!(row.service, "shop.test");
        assert_eq!(row.item_id, id.to_string());
        assert_eq!(row.username, "Ann");
        assert_eq!(row.credential_id, key.credential_id);
        assert_eq!(row.user_handle, b"user-1");
        Ok(())
    };
    check()?;
    let ItemKind::Login(l) = &mut login.kind else {
        return Err("login".into());
    };
    l.urls.clear();
    db.put(login.clone())?;
    check()?;
    let ItemKind::Login(l) = &mut login.kind else {
        return Err("login".into());
    };
    l.password = Some(SecretText::from("pw".to_owned()));
    for url in ["https://shop.test", "androidapp://shop.app"] {
        l.urls.push(UrlMatch {
            url: url.into(),
            rule: UrlRule::Domain,
        });
    }
    db.put(login.clone())?;
    let rows = provider.identities()?;
    assert_eq!(rows.len(), 2);
    assert!(
        rows.iter()
            .any(|r| r.kind == CredentialKind::Password && r.service == "shop.test")
    );
    assert!(rows.iter().all(|r| r.service != "shop.app"));
    db.set_suggest_while_locked(false)?;
    assert_eq!(provider.identities()?, []);
    db.set_suggest_while_locked(true)?;
    let ItemKind::Login(l) = &mut login.kind else {
        return Err("login".into());
    };
    l.hide_while_locked = true;
    db.put(login.clone())?;
    let sel = rs_pass_ffi::CredentialSelection {
        from_locked: true,
        ..pick(&db.id().to_string(), &id.to_string(), "Ann")
    };
    assert_eq!(provider.identities()?, []);
    assert!(provider.login(&sel, &web("https://shop.test")).is_err());
    assert!(
        provider
            .passkey_assertion(&sel, key.credential_id, "shop.test", vec![7; 32], true)
            .is_err()
    );
    assert_eq!(db.human_activity()?, []);
    if let ItemKind::Login(l) = &mut login.kind {
        l.hide_while_locked = false;
    }
    db.put(login)?;
    db.trash(id)?;
    assert_eq!(provider.identities()?, []);
    db.restore(id)?;
    assert_eq!(provider.identities()?.len(), 2);
    travel::enable(account.dir.path(), db.kek(), &[db.id()])?;
    assert!(db.quicktype_identities()?.is_empty());
    assert_eq!(provider.identities()?, []);
    Ok(())
}

#[test]
fn a_locked_choice_cannot_follow_a_renamed_login_after_unlock() -> TestResult {
    let fx = Fixture::new()?;
    let locked = fx.locked()?;
    let web_target = web("https://mail.example.com");
    let app_target = app("com.example.mail");
    let rows = [
        locked.suggestions(&web_target),
        locked.suggestions(&app_target),
    ];
    let mut editor = Vault::unlock_with_key(
        &fx.dir.path().join("vault.rspass"),
        &rs_pass_crypto::Kek::from_bytes(&zeroize::Zeroizing::new(
            fx.kek.as_slice().try_into().map_err(|_| "fixture")?,
        )),
    )?;
    let mut entry = editor.get(fx.mail)?;
    let ItemKind::Login(l) = &mut entry.kind else {
        return Err("login".into());
    };
    l.username = Some("changed".into());
    editor.put(entry)?;
    let unlocked = fx.unlocked()?;
    for (list, target) in rows.iter().zip([&web_target, &app_target]) {
        let row = &list[0];
        assert_eq!(row.username, "alice");
        assert!(unlocked.login(&selected(row), target).is_err());
    }
    assert_eq!(editor.human_activity()?, []);
    assert_eq!(unlocked.password_picker("")?.recent, []);
    assert!(
        unlocked
            .passkey_upgrade(
                creation("example.com", "changed"),
                &fx.vault.to_string(),
                &fx.mail.to_string()
            )
            .is_err()
    );
    let mut entry = editor.get(fx.mail)?;
    let ItemKind::Login(l) = &mut entry.kind else {
        return Err("login".into());
    };
    l.username = Some("alice".into());
    l.password = Some(SecretText::from("rotated".to_owned()));
    editor.put(entry)?;
    for (list, target) in rows.iter().zip([&web_target, &app_target]) {
        assert_eq!(
            unlocked.login(&selected(&list[0]), target)?.password,
            "rotated"
        );
    }
    assert_eq!(editor.human_activity()?.len(), 2);
    Ok(())
}

#[test]
fn fill_once_requires_the_original_login_after_the_site_warning() -> TestResult {
    let item = login("Site", "https://shop.test", "Ann", "pw");
    let id = item.id;
    let account = Account::with(vec![item])?;
    let provider = account.unlocked()?;
    let mut editor = writer(&account)?;
    let choice = selected(&provider.password_picker("Site")?.results[0]);
    let other = web("https://other.test");
    let origin = provider
        .password_destination(&choice, &other)?
        .ok_or("origin")?;
    let mut changed = editor.get(id)?;
    if let ItemKind::Login(l) = &mut changed.kind {
        l.urls[0].url = "https://replacement.test".into();
    }
    editor.put(changed)?;
    assert!(matches!(
        provider.confirmed_password(&choice, &other, &origin),
        Err(FfiError::NoMatch)
    ));
    assert_eq!(editor.human_activity()?, []);
    Ok(())
}
