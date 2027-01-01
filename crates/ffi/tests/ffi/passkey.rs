//! Passkeys created by the iOS extension: placement as the browser extension, creation over the
//! OS request, and the upgrade right after a password fill.

use super::account::{pick, selected};
use crate::{Account, TestResult, login};
use rs_pass_ffi::{CredentialKind, FfiError, PasskeyCreation};
use rs_pass_model::ItemKind;

pub(super) fn creation(rp_id: &str, user_name: &str) -> PasskeyCreation {
    PasskeyCreation {
        rp_id: rp_id.into(),
        user_name: user_name.into(),
        user_handle: b"user-1".to_vec(),
        algorithms: vec![-7],
        excluded_credential_ids: Vec::new(),
        user_verification_required: false,
    }
}

#[test]
fn passkey_goes_to_the_login_of_the_site_or_a_new_login_and_signs_in() -> TestResult {
    let shop = login("Shop", "https://login.shop.test", "Ann", "pw");
    let shop_id = shop.id.to_string();
    let account = Account::with(vec![shop])?;
    let unlocked = account.unlocked()?;

    let place = unlocked.passkey_place(creation("shop.test", " ann "))?;
    assert_eq!(place.item_id.as_deref(), Some(shop_id.as_str()));
    assert_eq!(place.title.as_deref(), Some("Shop"));
    assert!(!place.exists);
    // Another user's passkey never joins Ann's login: a new login, as the browser extension.
    let other = unlocked.passkey_place(creation("shop.test", "bob"))?;
    assert_eq!(other.item_id, None);

    let made =
        unlocked.passkey_create(creation("shop.test", "ann"), place.vault_id, place.item_id)?;
    let ItemKind::Login(stored) = account.item(&shop_id)?.kind else {
        return Err("not a login".into());
    };
    assert_eq!(stored.passkeys.len(), 1);
    assert_eq!(stored.passkeys[0].credential_id, made.credential_id);
    let vault = account.item(&shop_id)?.vault_id.to_string();
    let signed = unlocked.passkey_assertion(
        &pick(&vault, &shop_id, "ann"),
        made.credential_id.clone(),
        "shop.test",
        vec![7; 32],
        true,
    )?;
    assert_eq!(signed.credential_id, made.credential_id);

    let mut again = creation("shop.test", "ann");
    again.excluded_credential_ids = vec![made.credential_id];
    assert!(unlocked.passkey_place(again.clone())?.exists);
    assert!(matches!(
        unlocked.passkey_create(again, None, Some(shop_id)),
        Err(FfiError::Invalid { .. })
    ));

    let none = unlocked.passkey_place(creation("other.test", "ann"))?;
    assert_eq!(none.item_id, None);
    assert!(none.vaults[0].personal);
    unlocked.passkey_create(creation("other.test", "ann"), None, None)?;
    let found = unlocked.suggestions(&crate::web("https://other.test/"))?;
    assert!(
        found
            .iter()
            .any(|s| s.kind == CredentialKind::Passkey && s.title == "other.test")
    );
    Ok(())
}

#[test]
fn upgrade_only_into_the_filled_login_of_the_same_user_once() -> TestResult {
    let shop = login("Shop", "https://login.shop.test", "Ann", "pw");
    let shop_id = shop.id.to_string();
    let account = Account::with(vec![shop])?;
    let unlocked = account.unlocked()?;
    let vault = account.item(&shop_id)?.vault_id.to_string();
    unlocked.retain_vault(&vault)?;

    for wrong in [creation("shop.test", "bob"), creation("other.test", "ann")] {
        unlocked.login(
            &pick(&vault, &shop_id, "Ann"),
            &crate::web("https://login.shop.test"),
        )?;
        assert!(matches!(
            unlocked.passkey_upgrade(wrong, &vault, &shop_id),
            Err(FfiError::NoMatch)
        ));
    }
    unlocked.login(
        &pick(&vault, &shop_id, "Ann"),
        &crate::web("https://login.shop.test"),
    )?;
    unlocked.passkey_upgrade(creation("shop.test", "ANN"), &vault, &shop_id)?;
    let ItemKind::Login(stored) = account.item(&shop_id)?.kind else {
        return Err("not a login".into());
    };
    assert_eq!(stored.passkeys.len(), 1);
    assert!(matches!(
        unlocked.passkey_upgrade(creation("shop.test", "ann"), &vault, &shop_id),
        Err(FfiError::NoMatch)
    ));
    Ok(())
}

#[test]
fn exchange_copies_only_passkeys_and_merges_a_repeated_import() -> TestResult {
    let shop = login("Shop", "https://login.shop.test", "Ann", "pw");
    let shop_id = shop.id.to_string();
    let source = Account::with(vec![shop])?;
    let source_vault = source.item(&shop_id)?.vault_id.to_string();
    let unlocked = source.unlocked()?;
    unlocked.login(
        &pick(&source_vault, &shop_id, "Ann"),
        &crate::web("https://login.shop.test"),
    )?;
    let made = unlocked.passkey_upgrade(creation("shop.test", "ann"), &source_vault, &shop_id)?;
    let exported = unlocked.export_passkey_exchange(&source_vault)?;

    let existing = login("Other", "https://other.test", "Ann", "other");
    let existing_id = existing.id.to_string();
    let destination = Account::with(vec![existing])?;
    let destination_vault = destination.item(&existing_id)?.vault_id.to_string();
    let unlocked = destination.unlocked()?;
    unlocked.import_passkey_exchange(&destination_vault, exported.clone())?;
    unlocked.import_passkey_exchange(&destination_vault, exported)?;
    let found = unlocked
        .suggestions(&crate::web("https://login.shop.test"))?
        .into_iter()
        .filter(|suggestion| suggestion.kind == CredentialKind::Passkey)
        .collect::<Vec<_>>();
    let [passkey] = found.as_slice() else {
        return Err("expected exactly one imported passkey".into());
    };
    let ItemKind::Login(stored) = destination.item(&passkey.item_id)?.kind else {
        return Err("expected an imported login".into());
    };
    assert!(stored.password.is_none());
    assert!(
        unlocked
            .login(&selected(passkey), &crate::web("https://login.shop.test"))
            .is_err()
    );
    assert_eq!(
        unlocked
            .passkey_assertion(
                &selected(passkey),
                made.credential_id.clone(),
                "shop.test",
                vec![7; 32],
                true,
            )?
            .credential_id,
        made.credential_id,
    );
    Ok(())
}

#[test]
fn registration_and_upgrade_cannot_follow_a_changed_recipient() -> TestResult {
    for upgrade in [false, true] {
        for change in ["rename", "clear", "site", "trash", "key", "note"] {
            check_recipient(upgrade, change)?;
        }
    }
    Ok(())
}

fn check_recipient(upgrade: bool, change: &str) -> TestResult {
    let shop = login("Shop", "https://shop.test", "Ann", "pw");
    let item = shop.id;
    let account = Account::with(vec![shop])?;
    let mut writer = super::account::writer(&account)?;
    let unlocked = account.unlocked()?;
    let request = || creation("shop.test", "Ann");
    let place = unlocked.passkey_place(request())?;
    let (v, i) = (place.vault_id.ok_or("vault")?, place.item_id.ok_or("item")?);
    if upgrade {
        unlocked.login(&pick(&v, &i, "Ann"), &crate::web("https://shop.test"))?;
    }
    let mut changed = writer.get(item)?;
    let ItemKind::Login(l) = &mut changed.kind else {
        return Err("login".into());
    };
    match change {
        "rename" => l.username = Some("Bob".into()),
        "clear" => l.username = None,
        "site" => l.urls.clear(),
        "note" => changed.notes = Some(rs_pass_model::SecretText::from("note".to_owned())),
        "trash" => writer.trash(item)?,
        "key" => {
            account
                .unlocked()?
                .passkey_create(request(), Some(v.clone()), Some(i.clone()))?;
        }
        _ => return Err("unknown change".into()),
    }
    if !matches!(change, "trash" | "key") {
        writer.put(changed)?;
    }
    let revision = || -> rs_pass_vault::Result<_> {
        Ok(rs_pass_vault::Vault::login_revision(
            &writer.current_revision(item)?,
        ))
    };
    let before = revision()?;
    let result = if upgrade {
        unlocked.passkey_upgrade(request(), &v, &i)
    } else {
        unlocked.passkey_create(request(), Some(v), Some(i))
    };
    if change == "note" {
        result?;
        assert_ne!(before, revision()?);
        let now = writer.get(item)?;
        assert_eq!(
            now.notes.as_ref().map(rs_pass_model::SecretText::expose),
            Some("note")
        );
        assert!(matches!(now.kind, ItemKind::Login(l) if l.passkeys.len() == 1));
    } else {
        assert!(result.is_err(), "accepted {change} (upgrade={upgrade})");
        assert_eq!(before, revision()?);
    }
    Ok(())
}

#[test]
fn excluded_credentials_ignore_the_presence_of_a_login_url() -> TestResult {
    let account = Account::with(vec![])?;
    let mut writer = super::account::writer(&account)?;
    let provider = account.unlocked()?;
    let other = account.unlocked()?;
    let mut request = creation("shop.test", "Ann");
    let created = other.passkey_create(request.clone(), None, None)?;
    let mut item = writer.active_passkey_items(None)?.pop().ok_or("missing")?;
    let id = item.id;
    let ItemKind::Login(l) = &mut item.kind else {
        return Err("login".into());
    };
    l.urls.clear();
    writer.put(item)?;
    request.excluded_credential_ids.push(created.credential_id);
    for reader in [&provider, &account.unlocked()?] {
        assert!(reader.passkey_place(request.clone())?.exists);
        assert!(matches!(
            reader.passkey_create(request.clone(), None, None),
            Err(FfiError::Invalid { .. })
        ));
    }
    assert_eq!(writer.active_passkey_items(None)?.len(), 1);
    writer.trash(id)?;
    let before = writer.human_activity()?.len();
    assert!(
        other
            .passkey_assertion(
                &pick(&writer.id().to_string(), &id.to_string(), "Ann"),
                request.excluded_credential_ids[0].clone(),
                "shop.test",
                vec![7; 32],
                true
            )
            .is_err()
    );
    assert_eq!(writer.human_activity()?.len(), before);
    assert!(!other.passkey_place(request.clone())?.exists);
    other.passkey_create(request, None, None)?;
    Ok(())
}

#[test]
fn shared_passkey_exclusions_apply_even_when_only_the_personal_vault_is_writable() -> TestResult {
    use rs_pass_vault::{Role, vault_path_in};
    for role in [Role::Viewer, Role::Editor] {
        let owner = Account::with(vec![])?;
        let mut source = super::account::writer(&owner)?;
        let mut request = creation("shop.test", "Ann");
        let key = owner
            .unlocked()?
            .passkey_create(request.clone(), None, None)?;
        let mut standalone = source.active_passkey_items(None)?.pop().ok_or("missing")?;
        let ItemKind::Login(l) = &mut standalone.kind else {
            return Err("login".into());
        };
        l.urls.clear();
        source.put(standalone)?;
        let login = login("Site", "https://mail.test", "Ann", "pw");
        source.put(login)?;
        let member = Account::with(vec![])?;
        let anchor = super::account::writer(&member)?;
        let folder = tempfile::tempdir()?;
        source.sync_attach(folder.path())?;
        source.share(anchor.member_key(), role)?;
        source.sync_now()?;
        std::fs::create_dir(member.dir.path().join("vaults"))?;
        let shared = anchor.join_shared(
            anchor.kek(),
            folder.path(),
            &vault_path_in(member.dir.path(), source.id()),
        )?;
        let provider = member.unlocked()?;
        request.excluded_credential_ids.push(key.credential_id);
        let place = provider.passkey_place(request.clone())?;
        assert!(place.exists);
        assert!(place.item_id.is_none());
        assert_eq!(
            place
                .vaults
                .iter()
                .any(|v| v.vault_id == shared.id().to_string()),
            role == Role::Editor
        );
        assert!(matches!(
            provider.passkey_create(request.clone(), None, None),
            Err(FfiError::Invalid { .. })
        ));
        assert_eq!(anchor.items(rs_pass_vault::Scope::All)?.len(), 0);
        assert_eq!(shared.active_passkey_items(None)?.len(), 1);
        let review = provider.login_check("https://mail.test", "Ann", "new".into())?;
        if role == Role::Editor {
            assert_eq!(review.vault_id, Some(shared.id().to_string()));
            assert_eq!(review.action, rs_pass_ffi::SaveAction::Update);
        } else {
            assert_eq!(review.action, rs_pass_ffi::SaveAction::None);
        }
        request.excluded_credential_ids = vec![vec![3; 16]];
        assert!(!provider.passkey_place(request.clone())?.exists);
        provider.passkey_create(request, None, None)?;
        assert_eq!(anchor.active_passkey_items(None)?.len(), 1);
    }
    Ok(())
}

#[test]
fn exchange_rechecks_the_destination_after_preview_and_exports_only_current_active_keys()
-> TestResult {
    use rs_pass_import_export::{Format, ImportOptions, import};
    use rs_pass_model::Timestamp;
    use rs_pass_vault::Scope;
    use zeroize::Zeroizing;
    let source = Account::with(vec![])?;
    let source_db = super::account::writer(&source)?;
    let open = source.unlocked()?;
    let key = source
        .unlocked()?
        .passkey_create(creation("shop.test", "Ann"), None, None)?;
    let source_id = source_db.id().to_string();
    let bytes = Zeroizing::new(open.export_passkey_exchange(&source_id)?);
    for change in ["rename", "move", "trash", "credential"] {
        let candidate = login("Candidate", "https://shop.test", "Ann", "pw");
        let id = candidate.id;
        let destination = Account::with(vec![candidate])?;
        let stale = destination.unlocked()?;
        let mut editor = super::account::writer(&destination)?;
        let target = editor.id().to_string();
        let options = ImportOptions {
            vault_id: editor.id(),
            now: Timestamp(1),
            password: None,
            keyfile: None,
        };
        let incoming = import(Format::Cxf, &bytes, &options)?.items;
        let preview = editor.import_preview(&incoming)?;
        assert_eq!(preview.duplicates.len(), 1);
        assert_eq!(preview.duplicates[0].existing, Some(id));
        if change == "trash" {
            editor.trash(id)?;
        } else if change == "credential" {
            let mut other = login("Owner", "https://other.test", "Bob", "pw");
            let ItemKind::Login(l) = &mut other.kind else {
                return Err("login".into());
            };
            let ItemKind::Login(copied) = &incoming[0].kind else {
                return Err("login".into());
            };
            l.passkeys.clone_from(&copied.passkeys);
            editor.put(other)?;
        } else {
            let mut changed = editor.get(id)?;
            let ItemKind::Login(l) = &mut changed.kind else {
                return Err("login".into());
            };
            if change == "move" {
                l.urls.clear();
            } else {
                l.username = Some("Bob".into());
            }
            editor.put(changed)?;
        }
        stale.import_passkey_exchange(&target, bytes.to_vec())?;
        let mut db = super::account::writer(&destination)?;
        let items = db.items(Scope::All)?;
        assert_eq!(items.len(), 2);
        let owners = db.active_passkey_items(None)?;
        assert_eq!(owners.len(), 1);
        assert_ne!(owners[0].id, id);
        let ItemKind::Login(held) = &owners[0].kind else {
            return Err("owner".into());
        };
        assert_eq!(held.passkeys.len(), 1);
        assert_eq!(held.passkeys[0].credential_id, key.credential_id);
        assert!(matches!(db.get(id)?.kind, ItemKind::Login(l) if l.passkeys.is_empty()));
        db.trash(owners[0].id)?;
        assert!(matches!(
            stale.export_passkey_exchange(&target),
            Err(FfiError::NoMatch)
        ));
        db.restore(owners[0].id)?;
        let payload = Zeroizing::new(stale.export_passkey_exchange(&target)?);
        let exported = import(Format::Cxf, &payload, &options)?.items;
        assert_eq!(exported.len(), 1);
        assert!(
            matches!(&exported[0].kind, ItemKind::Login(l) if l.passkeys[0].credential_id == key.credential_id)
        );
    }
    Ok(())
}
