//! Saving logins from the OS save offer: same rules as the desktop bridge.

use super::account::writer;
use crate::{Account, TestResult, login};
use rs_pass_ffi::{FfiError, LoginCheck, LoginUpdate, SaveAction};
use rs_pass_model::{ItemKind, SecretText};
use rs_pass_vault::{ActivityAction, Scope, Vault};

fn reviewed(check: &LoginCheck) -> Option<LoginUpdate> {
    Some(LoginUpdate {
        item_id: check.item_id.clone()?,
        revision: check.revision.clone()?,
    })
}

const SITE: &str = "https://www.shop.test/login";

#[test]
fn check_finds_stored_changed_and_new_logins() -> TestResult {
    let stored = login("Shop", "https://shop.test", "Ann", "old");
    let id = stored.id.to_string();
    let account = Account::with(vec![stored])?;
    let unlocked = account.unlocked()?;

    let same = unlocked.login_check(SITE, " ann ", "old".into())?;
    assert_eq!(same.action, SaveAction::None);

    let changed = unlocked.login_check(SITE, "ann", "new".into())?;
    assert_eq!(changed.action, SaveAction::Update);
    assert!(changed.revision.is_some());
    assert_eq!(changed.item_id.as_deref(), Some(id.as_str()));
    assert_eq!(changed.title.as_deref(), Some("Shop"));

    let other = unlocked.login_check(SITE, "bob", "new".into())?;
    assert_eq!(other.action, SaveAction::Save);
    assert!(other.revision.is_none());
    assert_eq!(other.vaults.len(), 1);
    assert!(other.vaults[0].personal);

    assert!(matches!(
        unlocked.login_check(SITE, "ann", String::new()),
        Err(FfiError::Invalid { .. })
    ));
    Ok(())
}

#[test]
fn save_adds_a_login_titled_by_the_host_or_the_os_title() -> TestResult {
    let account = Account::with(Vec::new())?;
    let unlocked = account.unlocked()?;
    let id = unlocked.login_save(SITE, " bob ", "pw".into(), None, None, None)?;
    let item = account.item(&id.item_id)?;
    assert_eq!(item.title, "shop.test");
    let ItemKind::Login(l) = item.kind else {
        return Err("login".into());
    };
    assert_eq!(l.username.as_deref(), Some("bob"));
    assert_eq!(l.password.as_ref().map(SecretText::expose), Some("pw"));
    assert_eq!(l.urls[0].url, "https://www.shop.test");

    let named =
        unlocked.login_save(SITE, "eve", "pw".into(), Some("My Shop".into()), None, None)?;
    assert_eq!(account.item(&named.item_id)?.title, "My Shop");
    // The new login is found by the next check.
    let again = unlocked.login_check(SITE, "bob", "pw".into())?;
    assert_eq!(again.action, SaveAction::None);
    Ok(())
}

#[test]
fn save_updates_a_matching_login_and_keeps_the_old_password() -> TestResult {
    let stored = login("Shop", "https://shop.test", "ann", "old");
    let id = stored.id.to_string();
    let account = Account::with(vec![stored])?;
    let unlocked = account.unlocked()?;
    let check = unlocked.login_check(SITE, "ann", "new".into())?;
    let saved = unlocked.login_save(
        SITE,
        "ann",
        "new".into(),
        None,
        check.vault_id.clone(),
        reviewed(&check),
    )?;
    assert!(saved.changed);
    assert_eq!(saved.item_id, id);
    let ItemKind::Login(l) = account.item(&id)?.kind else {
        return Err("login".into());
    };
    assert_eq!(l.password.as_ref().map(SecretText::expose), Some("new"));
    assert_eq!(l.password_history.len(), 1);

    let vault = rs_pass_ffi::vault_files(account.data())?[0]
        .vault_id
        .clone();
    assert!(matches!(
        unlocked.login_save(
            "https://evil.test/",
            "ann",
            "x".into(),
            None,
            Some(vault),
            reviewed(&check)
        ),
        Err(FfiError::NotFound)
    ));
    Ok(())
}

#[test]
fn another_password_requires_review_and_an_already_saved_pair_is_a_noop() -> TestResult {
    for current in ["other", "submitted"] {
        let item = login("Shop", SITE, "ann", "original");
        let id = item.id;
        let account = Account::with(vec![item])?;
        let provider = account.unlocked()?;
        let mut writer = writer(&account)?;
        let review = || provider.login_check(SITE, "ann", "submitted".into());
        let confirm = |check: rs_pass_ffi::LoginCheck| {
            provider.login_save(
                SITE,
                "ann",
                "submitted".into(),
                None,
                check.vault_id.clone(),
                reviewed(&check),
            )
        };
        let shown = review()?;
        writer.set_login_password(id, SITE, "ann", current)?;
        let stamp = Vault::login_revision(&writer.current_revision(id)?);
        let result = confirm(shown);
        if current == "other" {
            assert!(matches!(result, Err(FfiError::NotFound)));
        } else {
            let saved = result?;
            assert_eq!(saved.item_id, id.to_string());
            assert!(!saved.changed);
        }
        assert_eq!(stamp, Vault::login_revision(&writer.current_revision(id)?));
        assert_eq!(writer.human_activity()?, []);
        if current == "other" {
            assert!(confirm(review()?)?.changed);
            assert_eq!(writer.human_activity()?.len(), 1);
        }
    }
    Ok(())
}

#[test]
fn mobile_confirmations_use_the_shown_revision_even_after_another_unlock() -> TestResult {
    for url in [SITE, "androidapp://com.example.app"] {
        for edit in ["name", "site", "trash", "note"] {
            let original = login("Site", url, "Ann", "old");
            let id = original.id;
            let account = Account::with(vec![original])?;
            let mut editor = writer(&account)?;
            let provider = account.unlocked()?;
            let barrier = std::sync::Barrier::new(2);
            let shown =
                std::thread::scope(|scope| -> Result<LoginCheck, Box<dyn std::error::Error>> {
                    let other = scope.spawn(|| -> rs_pass_vault::Result<()> {
                        barrier.wait();
                        if edit == "trash" {
                            return editor.trash(id);
                        }
                        let mut item = editor.get(id)?;
                        let ItemKind::Login(l) = &mut item.kind else {
                            return Err(rs_pass_vault::Error::Format);
                        };
                        match edit {
                            "name" => l.username = Some("Bob".into()),
                            "site" => l.urls.clear(),
                            _ => item.notes = Some(SecretText::from("parallel".to_owned())),
                        }
                        editor.put(item)
                    });
                    let shown = provider.login_check(url, "Ann", "new".into());
                    barrier.wait();
                    other.join().map_err(|_| "writer")??;
                    Ok(shown?)
                })?;
            let revision = reviewed(&shown).ok_or("missing review")?;
            let stamp = Vault::login_revision(&editor.current_revision(id)?);
            let receiver = account.unlocked()?;
            let confirm =
                |vault, update| receiver.login_save(url, "Ann", "new".into(), None, vault, update);
            assert!(confirm(None, Some(revision.clone())).is_err());
            assert!(
                confirm(
                    shown.vault_id.clone(),
                    Some(LoginUpdate {
                        revision: String::new(),
                        ..revision.clone()
                    })
                )
                .is_err()
            );
            let saved = confirm(shown.vault_id, Some(revision));
            let now = editor.get(id)?;
            if edit == "note" {
                assert!(saved?.changed);
                assert_eq!(now.notes.as_ref().map(SecretText::expose), Some("parallel"));
                let ItemKind::Login(l) = now.kind else {
                    return Err("login".into());
                };
                assert_eq!(l.password_history.len(), 1);
                assert_eq!(l.password.as_ref().map(SecretText::expose), Some("new"));
                let events = editor.human_activity()?;
                assert_eq!(events.len(), 1);
                assert_eq!(events[0].action, ActivityAction::Edited);
            } else {
                assert!(matches!(saved, Err(FfiError::NotFound)));
                assert_eq!(stamp, Vault::login_revision(&editor.current_revision(id)?));
                assert_eq!(editor.human_activity()?, []);
            }
        }
    }
    Ok(())
}

#[test]
fn two_confirmations_create_one_login_and_an_explicit_destination_gets_its_own_site() -> TestResult
{
    let account = Account::with(vec![])?;
    let db = writer(&account)?;
    let work = db.create_vault(db.kek(), account.dir.path(), "Work")?;
    let first = account.unlocked()?;
    let second = account.unlocked()?;
    for a in [&first, &second] {
        assert_eq!(
            a.login_check(SITE, "Ann", "pw".into())?.action,
            SaveAction::Save
        );
    }
    let barrier = std::sync::Barrier::new(2);
    let save = |p: &rs_pass_ffi::UnlockedAccount| {
        barrier.wait();
        p.login_save(SITE, "Ann", "pw".into(), None, None, None)
    };
    let (a, b) = std::thread::scope(|scope| {
        let one = scope.spawn(|| save(&first));
        let two = save(&second);
        (one.join().expect("first"), two)
    });
    let (a, b) = (a?, b?);
    assert_eq!(a.item_id, b.item_id);
    assert_ne!(a.changed, b.changed);
    assert_eq!(db.items(Scope::All)?.len(), 1);
    assert_eq!(db.human_activity()?.len(), 1);
    let new = second.login_save(
        "https://elsewhere.test",
        "Ann",
        "pw".into(),
        None,
        Some(work.id().to_string()),
        None,
    )?;
    assert!(new.changed);
    assert_eq!(work.items(Scope::All)?.len(), 1);
    assert_eq!(db.items(Scope::All)?.len(), 1);
    Ok(())
}

#[test]
fn recreated_vault_is_readable_but_can_never_be_a_save_or_update_destination() -> TestResult {
    let account = Account::with(vec![])?;
    let db = writer(&account)?;
    let mut old = db.create_vault(db.kek(), account.dir.path(), "Work")?;
    let login = login("Shop", SITE, "Ann", "old");
    let id = login.id;
    old.put(login)?;
    let provider = account.unlocked()?;
    let shown = provider.login_check(SITE, "Ann", "new".into())?;
    let new = old.recreate(db.kek(), account.dir.path())?.vault;
    let stale = provider.login_save(
        SITE,
        "Ann",
        "new".into(),
        None,
        shown.vault_id.clone(),
        reviewed(&shown),
    );
    assert!(matches!(stale, Err(FfiError::NotFound)));
    let reopened = account.unlocked()?;
    let target = new.id().to_string();
    let review = reopened.login_check(SITE, "Ann", "new".into())?;
    assert_eq!(review.vault_id, Some(target.clone()));
    let offer = reopened.login_check(SITE, "other", "new".into())?;
    assert_eq!(offer.vaults.len(), 2);
    assert!(
        offer
            .vaults
            .iter()
            .all(|v| v.vault_id != old.id().to_string())
    );
    let place = reopened.passkey_place(super::passkey::creation("shop.test", "Ann"))?;
    assert_eq!(place.vault_id, Some(target));
    assert_eq!(place.vaults, offer.vaults);
    assert_eq!(old.get(id)?.title, "Shop");
    assert!(old.history(id)?.is_empty());
    assert_eq!(old.human_activity()?, []);
    Ok(())
}
