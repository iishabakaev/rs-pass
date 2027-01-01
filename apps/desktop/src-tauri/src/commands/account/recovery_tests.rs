use super::change::{Pending, PendingStage, apply, propose};
use super::*;
use crate::commands::tests::{PASSWORD, login, personal, session};
use crate::commands::{items, vault, vaults};
use rs_pass_vault::Scope;

#[test]
fn cancel_or_confirm_a_stale_kit_never_switches_a_vault() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    let pw = SecretString::from(PASSWORD);
    vault::create(&s, &pw)?;
    let old = stored_key(&s)?;
    let slot = Pending::default();
    let proposal = propose(&s, &pw, &slot)?;
    let saved = SecretString::from(proposal.secret_key);
    s.lock();
    vault::unlock(&s, &pw, None)?;
    assert_eq!(
        apply(&s, &pw, &saved, None, &slot, |_| {})
            .unwrap_err()
            .code,
        ErrorCode::Locked
    );
    let next = propose(&s, &pw, &slot)?;
    assert!(apply(&s, &pw, &saved, None, &slot, |_| {}).is_err());
    Vault::unlock(&s.vault_path, &pw, &old)?;
    assert!(Vault::unlock(&s.vault_path, &pw, &SecretKey::parse(&next.secret_key)?).is_err());
    Ok(())
}

#[test]
fn rekey_header_failure_survives_restart_and_resumes_with_both_kits() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    let pw = SecretString::from(PASSWORD);
    let original = vault::create(&s, &pw)?.emergency_kit;
    let old = SecretString::from(original.secret_key);
    let first = personal(&s);
    let work = vaults::add(&s, "Work")?.id;
    let id = crate::item_view::parse_vault_id(&work)?;
    let path = vault_path_in(&s.data_dir, id);
    items::create(&s, &login(None))?;
    items::create_in(&s, &login(None), Some(&work))?;
    s.with_vault_id(id, |v| Ok(v.reject_rekey_header_for_tests(true)?))?;
    let slot = Pending::default();
    let proposed = propose(&s, &pw, &slot)?;
    let saved = SecretString::from(proposed.secret_key);
    let result = apply(&s, &pw, &saved, None, &slot, |_| {})?;
    assert_eq!(result.switched.len(), 1);
    assert_eq!(result.switched[0].vault_id, first.to_string());
    assert!(matches!(result.not_rekeyed[0].stage, PendingStage::Staged));
    assert!(s.key_store.load(id)?.is_none());
    drop(s);
    let restarted = session(&dir);
    vault::unlock(&restarted, &pw, None)?;
    assert_eq!(restarted.with_vault(|v| Ok(v.list(Scope::All)?.len()))?, 1);
    let new = SecretKey::parse(saved.expose_secret())?;
    assert!(Vault::unlock(&path, &pw, &new).is_err());
    let unchanged = Vault::unlock(&path, &pw, &SecretKey::parse(old.expose_secret())?)?;
    assert_eq!(unchanged.list(Scope::All)?.len(), 1);
    unchanged.reject_rekey_header_for_tests(false)?;
    drop(unchanged);
    let result = apply(
        &restarted,
        &pw,
        &saved,
        Some(&old),
        &Pending::default(),
        |_| {},
    )?;
    assert!(result.not_rekeyed.is_empty());
    assert_eq!(result.switched.len(), 2);
    restarted.lock();
    vault::unlock(&restarted, &pw, None)?;
    let key = restarted.key_store.load(id)?.expect("switched key");
    let work = Vault::unlock(&path, &pw, &key)?;
    assert_eq!(work.list(Scope::All)?.len(), 1);
    assert_eq!(
        work.member_key().to_text(),
        restarted.with_vault(|v| Ok(v.member_key().to_text()))?
    );
    Ok(())
}

#[test]
fn rejoin_keeps_a_direct_only_sibling_in_place_for_pairing() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    let pw = SecretString::from(PASSWORD);
    vault::create(&s, &pw)?;
    let key = stored_key(&s)?;
    s.with_vault(|account| {
        let mut direct = account.create_vault(account.kek(), &s.data_dir, "Direct")?;
        direct.sync_attach_p2p(&rs_pass_vault::P2pSettings::default())?;
        let path = vault_path_in(&s.data_dir, direct.id());
        let old = Old {
            location: Location::of(&direct)?,
            vault: direct,
            path: path.clone(),
        };
        let report = join_rest(&s, account, vec![old], &pw, &key);
        assert_eq!(report.rescued, Vec::<String>::new());
        assert_eq!(report.failed.len(), 1);
        let reopened = Vault::unlock(&path, &pw, &key)?;
        assert!(reopened.sync_p2p()?.is_some());
        assert_eq!(report.failed[0].vault_id, reopened.id().to_string());
        assert_eq!(rs_pass_vault::vaults_in(&s.data_dir)?.len(), 2);
        Ok(())
    })
}

#[test]
fn rekey_does_not_restore_after_lock_or_failed_reopen() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    let pw = SecretString::from(PASSWORD);
    vault::create(&s, &pw)?;
    let key = Vault::unlock_key(&s.vault_path, &pw, &stored_key(&s)?)?;
    drop(s.take_account());
    let stopped = s.generation();
    s.lock();
    assert_eq!(
        change::reopen(&s, &key, stopped).unwrap_err().code,
        ErrorCode::Locked
    );
    assert!(!s.is_unlocked());
    let _backup = set_aside(&s.vault_path)?;
    assert!(change::reopen(&s, &key, s.generation()).is_err());
    assert!(!s.is_unlocked());
    Ok(())
}

#[cfg(unix)]
#[test]
fn rejoin_after_failed_install_preserves_the_original_and_publishes_one_complete_copy()
-> CommandResult<()> {
    use crate::commands::sync;
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().expect("profile");
    let owner = tempfile::tempdir().expect("owner");
    let shared = tempfile::tempdir().expect("folder");
    let first = session(&owner);
    let pw = SecretString::from(PASSWORD);
    let original = vault::create(&first, &pw)?.emergency_kit;
    first.with_vault(|v| Ok(v.sync_attach(shared.path())?))?;
    sync::sync_once(&first, personal(&first))?;
    let s = session(&dir);
    *s.sync.join_folder.lock().expect("lock") = Some(shared.path().to_owned());
    sync::join(&s, &pw, &SecretString::from(original.secret_key.clone()))?;
    let local = vaults::add(&s, "Local")?.id;
    let id = crate::item_view::parse_vault_id(&local)?;
    for name in ["one", "two", "three"] {
        let mut input = login(None);
        input.title = name.to_owned();
        items::create_in(&s, &input, Some(&local))?;
    }
    s.with_vault_id(id, |v| {
        for row in v.list(Scope::All)? {
            let mut item = v.get(row.id)?;
            item.title.push_str(" latest");
            v.put(item)?;
        }
        Ok(())
    })?;
    let saved = SecretString::from(rekey(&first, &pw)?.kit.secret_key);
    let dest = s.data_dir.join("vaults");
    let previous = std::fs::metadata(&dest).expect("vaults").permissions();
    std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o500)).expect("read only");
    let failure = rejoin(&s, &pw, &saved);
    std::fs::set_permissions(&dest, previous).expect("restore");
    assert!(failure.is_err());
    assert_eq!(rs_pass_vault::vaults_in(&s.data_dir)?.len(), 2);
    drop(s);
    let retry = session(&dir);
    vault::unlock(&retry, &pw, None)?;
    retry.with_vault_id(id, |v| complete_local_copy(v))?;
    let result = rejoin(&retry, &pw, &saved)?;
    assert_eq!(result.rescued, ["Local"]);
    assert!(result.failed.is_empty());
    drop(retry);
    let reopened = session(&dir);
    vault::unlock(&reopened, &pw, None)?;
    let files = rs_pass_vault::vaults_in(&reopened.data_dir)?;
    assert_eq!(files.len(), 2);
    let target = files.iter().find(|f| f.name == "Local").expect("one copy");
    assert_ne!(target.id, id);
    reopened.with_vault_id(target.id, |v| complete_local_copy(v))?;
    let backup = vault_path_in(&reopened.data_dir, id).with_extension("rspass.pre-rekey");
    complete_local_copy(&Vault::unlock(
        &backup,
        &pw,
        &SecretKey::parse(&original.secret_key)?,
    )?)
}

#[cfg(unix)]
fn complete_local_copy(v: &Vault) -> CommandResult<()> {
    let rows = v.list(Scope::All)?;
    assert_eq!(rows.len(), 3);
    for row in rows {
        let revisions = v.history(row.id)?;
        assert_eq!(revisions.len(), 1);
        assert_eq!(row.title, format!("{} latest", revisions[0].item.title));
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn rekey_uses_the_served_direct_endpoint_and_reports_the_other_methods_failure() -> CommandResult<()>
{
    use std::os::unix::fs::PermissionsExt as _;
    use std::sync::Arc;

    let dir = tempfile::tempdir().expect("profile");
    let folder = tempfile::tempdir().expect("folder");
    let s = session(&dir);
    let pw = SecretString::from(PASSWORD);
    vault::create(&s, &pw)?;
    items::create(&s, &login(None))?;
    let id = personal(&s);
    s.with_vault(|v| {
        v.sync_attach(folder.path())?;
        v.sync_now()?;
        v.sync_attach_p2p(&rs_pass_vault::P2pSettings::default())?;
        Ok(())
    })?;
    let endpoint = s.p2p.served(&s, id)?.node;
    let addr = endpoint.addr();
    assert!(addr.relay.is_none());
    assert!(addr.addrs.iter().all(|a| {
        a.parse::<std::net::SocketAddr>()
            .is_ok_and(|socket| socket.ip().is_loopback())
    }));
    let slot = Pending::default();
    let saved = SecretString::from(propose(&s, &pw, &slot)?.secret_key);
    assert!(Arc::ptr_eq(&endpoint, &s.p2p.served(&s, id)?.node));
    drop(endpoint);
    // Appending to the old log works. Creating a log for the new device does not.
    let devices = folder.path().join(id.to_string()).join("devices");
    let previous = std::fs::metadata(&devices).expect("devices").permissions();
    std::fs::set_permissions(&devices, std::fs::Permissions::from_mode(0o500)).expect("read only");
    let mut resumed = None;
    let outcome = apply(&s, &pw, &saved, None, &slot, |generation| {
        resumed = Some(generation);
    });
    std::fs::set_permissions(&devices, previous).expect("restore");
    let report = outcome?;
    assert_eq!(resumed, Some(s.generation()));
    assert_eq!(report.switched.len(), 1);
    let errors = &report.switched[0].sync_errors;
    assert!(
        errors
            .iter()
            .any(|e| e.diagnostic.as_deref() == Some("DESK-ACCOUNT-IO-DENIED")),
        "{errors:?}"
    );
    let opened = Vault::unlock(
        &s.vault_path,
        &pw,
        &SecretKey::parse(saved.expose_secret())?,
    )?;
    assert_eq!(opened.list(Scope::All)?.len(), 1);
    assert!(opened.sync_p2p()?.is_some());
    Ok(())
}

#[test]
fn rekey_after_rotation_error_stores_both_new_keys_and_resumes_after_restart() -> CommandResult<()>
{
    let dir = tempfile::tempdir().expect("profile");
    let pw = SecretString::from(PASSWORD);
    let s = session(&dir);
    let old = SecretString::from(vault::create(&s, &pw)?.emergency_kit.secret_key);
    let work = vaults::add(&s, "Work")?.id;
    let work_id = crate::item_view::parse_vault_id(&work)?;
    let first = personal(&s);
    items::create(&s, &login(None))?;
    items::create_in(&s, &login(None), Some(&work))?;
    s.with_vault(|v| Ok(v.reject_rekey_rotation_for_tests(true)?))?;
    let previous = s.generation();
    let changed = rekey(&s, &pw)?;
    assert_ne!(s.generation(), previous);
    assert_eq!(changed.switched.len(), 2);
    assert!(changed.switched[0].rotation_error.is_some());
    assert!(changed.switched[1].rotation_error.is_none());
    assert!(changed.not_rekeyed.is_empty());
    let saved = SecretString::from(changed.kit.secret_key);
    drop(s);
    let restarted = session(&dir);
    vault::unlock(&restarted, &pw, None)?;
    for (id, path) in [
        (first, restarted.vault_path.clone()),
        (work_id, vault_path_in(&restarted.data_dir, work_id)),
    ] {
        let key = restarted
            .key_store
            .load(id)?
            .ok_or(ErrorCode::SecretKeyRequired)?;
        assert!(key.to_text().expose_secret().eq(saved.expose_secret()));
        assert_eq!(Vault::unlock(&path, &pw, &key)?.list(Scope::All)?.len(), 1);
        assert!(Vault::unlock(&path, &pw, &SecretKey::parse(old.expose_secret())?).is_err());
    }
    restarted.with_vault(|v| Ok(v.reject_rekey_rotation_for_tests(false)?))?;
    let resumed = apply(
        &restarted,
        &pw,
        &saved,
        Some(&old),
        &Pending::default(),
        |_| {},
    )?;
    assert_eq!(resumed.switched.len(), 2);
    assert!(resumed.switched.iter().all(|v| v.rotation_error.is_none()));
    assert!(resumed.kit.secret_key.eq(saved.expose_secret()));
    Ok(())
}
