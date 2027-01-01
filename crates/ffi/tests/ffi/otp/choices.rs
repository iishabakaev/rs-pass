//! Unlocked source selection, visibility and delivery accounting.

use super::{Account, HOTP, TestResult, URI, hotp_login, login_uri, selected, web, writer};
use rs_pass_ffi::{CredentialKind, FfiError, UnlockedAccount};
use rs_pass_model::{CustomField, CustomFieldId, CustomKind, Item, ItemKind, SecretText, Totp};
use rs_pass_vault::{ActivityAction, Role, Vault};

pub(super) fn custom() -> CustomField {
    CustomField {
        id: Some(CustomFieldId::new_random()),
        label: "Token".into(),
        kind: CustomKind::Totp,
        value: SecretText::from(HOTP.to_owned()),
        section: None,
    }
}

fn standalone() -> Item {
    let mut item = hotp_login();
    item.kind = ItemKind::Totp(Totp {
        uri: SecretText::from(HOTP.to_owned()),
        issuer: None,
        account: Some("alice".into()),
    });
    item
}

fn timed() -> Item {
    let mut item = hotp_login();
    if let ItemKind::Login(l) = &mut item.kind {
        l.totp = Some(SecretText::from(URI.to_owned()));
        l.password = None;
    }
    item
}

#[test]
fn each_successful_code_release_counts_once_and_failed_picks_leave_no_activity() -> TestResult {
    let mut login = hotp_login();
    login.custom.push(custom());
    let account = Account::with(vec![login, standalone(), timed()])?;
    let provider = account.unlocked()?;
    let db = writer(&account)?;
    let target = web("https://example.com");
    let timed = provider.one_time_code_suggestions(&target)?;
    let code = selected(&timed[0]);
    let builtin = provider.counter_code_suggestions(&target)?;
    let manual = provider.other_counter_codes(&target)?;
    assert_eq!(manual.len(), 2);
    assert_eq!(db.human_activity()?, []);
    assert!(provider.consume_counter_code(&timed[0], &target).is_err());
    let mut wrong = code.clone();
    wrong.username = "renamed".into();
    assert!(provider.quicktype_code(&wrong, "example.com").is_err());
    assert!(provider.one_time_code(&wrong, &target).is_err());
    assert_eq!(db.human_activity()?, []);
    provider.quicktype_code(&code, "example.com")?;
    assert_eq!(db.human_activity()?.len(), 1);
    provider.one_time_code(&code, &target)?;
    assert_eq!(db.human_activity()?.len(), 2);
    for (n, row) in builtin.iter().chain(&manual).enumerate() {
        assert_eq!(provider.consume_counter_code(row, &target)?.code, "162583");
        let entries = db.human_activity()?;
        assert_eq!(entries.len(), 3 + n);
        assert!(entries.iter().all(|e| e.action == ActivityAction::Filled));
    }
    assert_eq!(provider.password_picker("")?.recent, []);
    Ok(())
}

#[test]
fn equal_sources_are_distinguished_only_after_unlock_and_only_work_advances() -> TestResult {
    use rs_pass_crypto::{SuggestKey, SymmetricKey as _};
    let mut item = hotp_login();
    item.custom.push(custom());
    let id = item.id;
    let account = Account::with(vec![item.clone()])?;
    let personal = writer(&account)?;
    let mut work = personal.create_vault(personal.kek(), account.dir.path(), "Work")?;
    if let ItemKind::Login(login) = &mut item.kind {
        login.password = Some(SecretText::from("work".to_owned()));
    }
    work.put(item)?;
    let provider = account.unlocked()?;
    let target = web("https://example.com");
    let key = SuggestKey::generate()?;
    provider.seal_locked_index(key.to_bytes().to_vec())?;
    let locked = rs_pass_ffi::LockedAccount::open(account.data(), key.to_bytes().to_vec())?;
    assert!(
        locked
            .suggestions(&target)
            .iter()
            .all(|s| s.vault_name.is_none() && s.site.is_none())
    );
    let logins = provider.suggestions(&target)?;
    let fields = provider.other_counter_codes(&target)?;
    for rows in [&fields, &logins] {
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].vault_name.as_deref(), Some("Personal"));
        assert_eq!(rows[1].vault_name.as_deref(), Some("Work"));
        assert_eq!(rows[1].vault_id, work.id().to_string());
        assert_eq!(rows[0].item_id, rows[1].item_id);
        assert_eq!(rows[1].site.as_deref(), Some("example.com"));
    }
    for v in [&personal, &work] {
        assert_eq!(v.get(id)?.custom[0].value.expose(), HOTP);
        assert_eq!(v.human_activity()?, []);
    }
    assert_eq!(
        provider.login(&selected(&logins[1]), &target)?.password,
        "work"
    );
    provider.consume_counter_code(&fields[1], &target)?;
    assert!(
        work.get(id)?.custom[0]
            .value
            .expose()
            .ends_with("counter=8")
    );
    assert_eq!(personal.get(id)?.custom[0].value.expose(), HOTP);
    assert_eq!(personal.human_activity()?, []);
    assert_eq!(work.human_activity()?.len(), 2);
    Ok(())
}

#[test]
fn a_renamed_hotp_login_invalidates_both_confirmations_inside_consumption() -> TestResult {
    let mut item = hotp_login();
    item.custom.push(custom());
    let id = item.id;
    let account = Account::with(vec![item])?;
    let provider = account.unlocked()?;
    let mut editor = writer(&account)?;
    let target = web("https://example.com");
    let builtin = provider.counter_code_suggestions(&target)?;
    let manual = provider.other_counter_codes(&target)?;
    let mut changed = editor.get(id)?;
    if let ItemKind::Login(l) = &mut changed.kind {
        l.username = Some("eve".into());
    }
    editor.put(changed)?;
    let stamp = Vault::login_revision(&editor.current_revision(id)?);
    for row in [&builtin[0], &manual[0]] {
        assert!(matches!(
            provider.consume_counter_code(row, &target),
            Err(FfiError::NoMatch)
        ));
    }
    assert_eq!(stamp, Vault::login_revision(&editor.current_revision(id)?));
    assert_eq!(login_uri(&editor.get(id)?), HOTP);
    assert_eq!(editor.get(id)?.custom[0].value.expose(), HOTP);
    assert_eq!(editor.human_activity()?, []);
    Ok(())
}

#[test]
fn backup_and_viewer_keep_time_codes_without_offering_counter_actions() -> TestResult {
    let mut item = hotp_login();
    item.custom.push(custom());
    let id = item.id;
    let account = Account::with(vec![item, standalone(), timed()])?;
    let mut owner = writer(&account)?;
    let target = web("https://example.com");
    let backup = tempfile::tempdir()?;
    rs_pass_vault::backup(
        &account.dir.path().join("vault.rspass"),
        &backup.path().join("vault.rspass"),
    )?;
    let copy =
        UnlockedAccount::with_kek(backup.path().display().to_string(), account.kek.to_vec())?;
    let viewer = Account::with(vec![])?;
    let anchor = writer(&viewer)?;
    let folder = tempfile::tempdir()?;
    owner.sync_attach(folder.path())?;
    owner.share(anchor.member_key(), Role::Viewer)?;
    owner.sync_now()?;
    std::fs::create_dir(viewer.dir.path().join("vaults"))?;
    let shared = anchor.join_shared(
        anchor.kek(),
        folder.path(),
        &rs_pass_vault::vault_path_in(viewer.dir.path(), owner.id()),
    )?;
    let viewer_ffi = viewer.unlocked()?;
    for provider in [copy, viewer_ffi] {
        assert_eq!(provider.counter_code_suggestions(&target)?, []);
        assert_eq!(provider.other_counter_codes(&target)?, []);
        let list = provider.one_time_code_suggestions(&target)?;
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].kind, CredentialKind::OneTimeCode);
        provider.one_time_code(&selected(&list[0]), &target)?;
        assert!(
            provider
                .consume_login_hotp(&owner.id().to_string(), &id.to_string(), &target)
                .is_err()
        );
    }
    assert!(shared.history(id)?.is_empty());
    Ok(())
}

#[test]
fn an_exhausted_source_is_hidden_even_with_another_live_counter_on_the_item() -> TestResult {
    let mut item = hotp_login();
    item.custom.push(custom());
    if let ItemKind::Login(l) = &mut item.kind {
        l.totp = Some(SecretText::from(
            HOTP.replace("counter=7", &format!("counter={}", u64::MAX)),
        ));
    }
    let account = Account::with(vec![item])?;
    let provider = account.unlocked()?;
    let target = web("https://example.com");
    assert_eq!(provider.counter_code_suggestions(&target)?, []);
    let choices = provider.other_counter_codes(&target)?;
    assert_eq!(choices.len(), 1);
    assert_eq!(
        provider.consume_counter_code(&choices[0], &target)?.code,
        "162583"
    );
    Ok(())
}
