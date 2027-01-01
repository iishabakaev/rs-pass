use rs_pass_model::VaultId;
use rs_pass_vault::{MemberKey, Role};
use secrecy::SecretString;

use super::{MemberRole, join, leave, members, share};
use crate::commands::tests::{PASSWORD, login, session};
use crate::commands::{account, items, sync, vault, vaults};
use crate::error::{CommandResult, ErrorCode};
use crate::item_view::ItemFilter;
use crate::state::Session;

fn in_vault(id: VaultId) -> ItemFilter {
    ItemFilter {
        vault: Some(id.to_string()),
        ..ItemFilter::default()
    }
}

fn personal(s: &Session) -> VaultId {
    s.with_vault(|v| Ok(v.id())).expect("unlocked")
}

#[test]
fn invalid_member_key_has_a_diagnostic_before_session_access() {
    let refused = tauri::async_runtime::block_on(super::member_key_check("invalid".to_owned()))
        .expect_err("invalid member key");
    assert_eq!(refused.code, ErrorCode::InvalidInput);
    let expected = if cfg!(mobile) {
        "MOB-ACCOUNT-APP"
    } else {
        "DESK-ACCOUNT-APP"
    };
    assert_eq!(refused.diagnostic.as_deref(), Some(expected));
}

#[test]
fn invited_member_joins_then_viewer_cannot_write_and_creator_cannot_leave() -> CommandResult<()> {
    let shared = tempfile::tempdir().expect("tempdir");
    let (a_dir, b_dir) = (
        tempfile::tempdir().expect("a"),
        tempfile::tempdir().expect("b"),
    );
    let pw = SecretString::from(PASSWORD);
    let a = session(&a_dir);
    vault::create(&a, &pw)?;
    let family: VaultId = vaults::add(&a, "Family")?.id.parse().expect("id");
    for _ in 0..2 {
        items::create_in(&a, &login(Some("s3cret")), Some(&family.to_string()))?;
    }
    a.with_vault_id(family, |v| Ok(v.sync_attach(shared.path())?))?;

    let b = session(&b_dir);
    vault::create(&b, &pw)?;
    let b_key = b.with_vault(|v| Ok(v.member_key().to_text()))?;
    let key = MemberKey::parse(&b_key).map_err(|_| ErrorCode::InvalidInput)?;
    let wrong = SecretString::from("not the master password");
    let refused = share(&a, family, key.clone(), MemberRole::Editor, &wrong).unwrap_err();
    assert_eq!(refused.code, ErrorCode::WrongPassword);
    assert_eq!(
        members(&a, family)?.len(),
        1,
        "no member added without the password"
    );
    share(&a, family, key, MemberRole::Editor, &pw)?;
    sync::sync_once(&a, family)?;

    let folder = shared.path().join(family.to_string());
    let joined = join(&b, family, |acc, kek, path| {
        acc.join_shared(kek, &folder, path)
    })?;
    assert_eq!((joined.role, joined.shared), (MemberRole::Editor, true));
    assert_eq!(items::list(&b, &in_vault(family))?.len(), 2);

    // A member's device in a shared vault: removing the member is the way, not revoking.
    items::create_in(&b, &login(None), Some(&family.to_string()))?;
    sync::sync_once(&b, family)?;
    sync::sync_once(&a, family)?;
    let b_device = sync::devices::devices(&b, family)?
        .into_iter()
        .find(|d| d.current)
        .expect("b")
        .id;
    assert!(
        sync::devices::devices(&a, family)?
            .iter()
            .any(|d| d.id == b_device)
    );
    let b_device = b_device.parse().expect("id");
    let refused = sync::devices::revoke(&a, family, b_device, &pw).unwrap_err();
    assert_eq!(refused.code, ErrorCode::InvalidInput);

    let b_user = members(&a, family)?
        .into_iter()
        .find(|m| !m.me)
        .expect("member")
        .user_id;
    a.with_vault_id(family, |v| {
        let user = super::parse_user_id(&b_user)?;
        Ok(v.set_member_role(user, Role::Viewer)?)
    })?;
    sync::sync_once(&a, family)?;
    sync::sync_once(&b, family)?;
    let denied = items::create_in(&b, &login(None), Some(&family.to_string())).unwrap_err();
    assert_eq!(denied.code, ErrorCode::ReadOnly);
    let groups: Vec<Vec<String>> = items::duplicates::list(&b)?
        .into_iter()
        .map(|g| g.items.into_iter().map(|i| i.id).collect())
        .collect();
    let resolved = items::duplicates::resolve(&b, &groups)?;
    assert_eq!(
        (resolved.trashed.len(), resolved.read_only),
        (0, 1),
        "a viewer's duplicates stay"
    );

    assert_eq!(leave(&a, family).unwrap_err().code, ErrorCode::CannotLeave);
    leave(&b, family)?;
    Ok(())
}

#[test]
fn other_device_rejoins_with_the_new_secret_key_after_rekey() -> CommandResult<()> {
    let shared = tempfile::tempdir().expect("tempdir");
    let (a_dir, second_dir) = (
        tempfile::tempdir().expect("a"),
        tempfile::tempdir().expect("second"),
    );
    let pw = SecretString::from(PASSWORD);
    let a = session(&a_dir);
    let kit = vault::create(&a, &pw)?.emergency_kit;
    let id = items::create(&a, &login(Some("s3cret")))?;
    let mine = personal(&a);
    a.with_vault(|v| Ok(v.sync_attach(shared.path())?))?;
    sync::sync_once(&a, mine)?;

    let second = session(&second_dir);
    *second.sync.join_folder.lock().expect("lock") = Some(shared.path().to_path_buf());
    sync::join(&second, &pw, &SecretString::from(kit.secret_key))?;

    let local = vaults::add(&second, "Local")?.id;
    items::create_in(&second, &login(Some("local")), Some(&local))?;

    let rekeyed = account::rekey(&a, &pw)?;
    assert!(rekeyed.not_rekeyed.is_empty());
    let new_kit = rekeyed.kit;
    let refused = sync::sync_once(&second, mine).unwrap_err();
    assert_eq!(refused.code, ErrorCode::Rekeyed);

    let result = account::rejoin(&second, &pw, &SecretString::from(new_kit.secret_key))?;
    assert_eq!(
        result.rescued,
        ["Local"],
        "never-synced vault moved to the new keys"
    );
    assert!(result.waiting.is_empty());
    let rescued = vaults::list(&second)?
        .into_iter()
        .find(|v| v.name == "Local")
        .expect("rescued vault");
    assert_eq!((rescued.items, rescued.id != local), (1, true));
    assert_eq!(items::reveal(&second, &id, "password")?.as_str(), "s3cret");
    assert!(sync::sync_once(&second, mine)?.is_some());
    assert!(
        second
            .vault_path
            .with_extension("rspass.pre-rekey")
            .exists()
    );
    Ok(())
}

#[test]
fn second_device_joins_an_own_unshared_vault() -> CommandResult<()> {
    let shared = tempfile::tempdir().expect("tempdir");
    let (a_dir, second_dir) = (
        tempfile::tempdir().expect("a"),
        tempfile::tempdir().expect("b"),
    );
    let pw = SecretString::from(PASSWORD);
    let a = session(&a_dir);
    let kit = vault::create(&a, &pw)?.emergency_kit;
    let work: VaultId = vaults::add(&a, "Work")?.id.parse().expect("id");
    items::create_in(&a, &login(Some("s3cret")), Some(&work.to_string()))?;
    let mine = personal(&a);
    a.with_vault(|v| Ok(v.sync_attach(shared.path())?))?;
    a.with_vault_id(work, |v| Ok(v.sync_attach(shared.path())?))?;
    sync::sync_once(&a, mine)?;
    sync::sync_once(&a, work)?;

    let second = session(&second_dir);
    *second.sync.join_folder.lock().expect("lock") = Some(shared.path().join(mine.to_string()));
    sync::join(&second, &pw, &SecretString::from(kit.secret_key))?;
    let folder = shared.path().join(work.to_string());
    let joined = join(&second, work, |acc, kek, path| {
        acc.join_shared(kek, &folder, path)
    })?;
    assert_eq!(joined.role, MemberRole::Owner);
    assert_eq!(items::list(&second, &in_vault(work))?.len(), 1);
    Ok(())
}
