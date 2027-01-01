use super::account::pick;
use rs_pass_crypto::{Kek, SuggestKey, SymmetricKey};
use rs_pass_ffi::{FfiError, LockedAccount, UnlockedAccount};
use rs_pass_vault::{ActivityAction, ActivitySource, Vault, travel};
use secrecy::SecretString;

use crate::{TestResult, login, web};

#[test]
fn replacing_personal_invalidates_both_cached_provider_views() -> TestResult {
    let dir = tempfile::tempdir()?;
    let profile = dir.path().join("current");
    #[cfg(not(windows))]
    std::fs::create_dir(&profile)?;
    // Windows keeps open SQLite files in place. Switch a directory junction so both
    // provider objects retain their open handles while the active profile changes.
    #[cfg(windows)]
    {
        std::fs::create_dir(dir.path().join("original"))?;
        let link = std::process::Command::new("cmd.exe")
            .current_dir(dir.path())
            .args(["/d", "/c", "mklink", "/J", "current", "original"])
            .status()?;
        assert!(link.success());
    }
    let data = profile.to_str().ok_or("test path")?;
    let path = profile.join("vault.rspass");
    let (mut a, _) = Vault::create_for_tests(&path, &SecretString::from("a"))?;
    let item = login("Mail", "https://example.test", "alice", "old");
    let id = item.id;
    a.put(item)?;
    let target = web("https://example.test");
    let key = SuggestKey::generate()?;
    a.store_locked_index(&profile, &key)?;
    let locked = LockedAccount::open(data, key.to_bytes().to_vec())?;
    let open = UnlockedAccount::with_kek(data.into(), a.kek().to_bytes().to_vec())?;
    assert_eq!(locked.suggestions(&target).len(), 1);
    assert_eq!(open.suggestions(&target)?.len(), 1);
    let captured = rs_pass_ffi::personal_vault_id(data)?;
    assert_eq!(captured, Some(a.id().to_string()));
    assert_eq!(open.personal_vault_id(), captured);
    let reviewed = open.login_check("https://example.test", "alice", "submitted".into())?;
    let upgrade = UnlockedAccount::with_kek(data.into(), a.kek().to_bytes().to_vec())?;
    upgrade.login(
        &pick(&a.id().to_string(), &id.to_string(), "alice"),
        &target,
    )?;
    let before = a.human_activity()?;
    assert_eq!(before.len(), 1);
    #[cfg(not(windows))]
    let old = rs_pass_vault::set_aside(&profile, &path, rs_pass_model::Timestamp(1))?
        .join("vault.rspass");
    #[cfg(windows)]
    let old = {
        std::fs::remove_dir(&profile)?;
        std::fs::create_dir(&profile)?;
        dir.path().join("original/vault.rspass")
    };
    assert_eq!(rs_pass_ffi::personal_vault_id(data)?, None);
    assert_eq!(open.personal_vault_id(), None);
    assert_eq!(locked.suggestions(&target), []);
    let (b, _) = Vault::create_for_tests(&path, &SecretString::from("b"))?;
    let other = UnlockedAccount::with_kek(data.into(), b.kek().to_bytes().to_vec())?;
    assert_ne!(other.personal_vault_id(), captured);
    assert_eq!(other.suggestions(&target)?, []);
    assert_eq!(open.personal_vault_id(), None);
    assert!(
        other
            .login_save(
                "https://example.test",
                "alice",
                "submitted".into(),
                None,
                reviewed.vault_id,
                Some(rs_pass_ffi::LoginUpdate {
                    item_id: reviewed.item_id.ok_or("item")?,
                    revision: reviewed.revision.ok_or("revision")?
                })
            )
            .is_err()
    );
    assert!(
        upgrade
            .passkey_upgrade(
                super::passkey::creation("example.test", "alice"),
                &a.id().to_string(),
                &id.to_string()
            )
            .is_err()
    );
    assert!(!rs_pass_ffi::biometric_unlock_allowed(
        data,
        &a.id().to_string()
    )?);
    verify_invalidated(
        &locked,
        &open,
        &pick(&a.id().to_string(), &id.to_string(), "alice"),
    )?;
    let old = Vault::unlock_with_key(&old, a.kek())?;
    assert_eq!(old.items(rs_pass_vault::Scope::All)?.len(), 1);
    assert!(old.history(id)?.is_empty());
    assert_eq!(old.human_activity()?, before);
    assert!(b.items(rs_pass_vault::Scope::All)?.is_empty());
    assert_eq!(b.human_activity()?, []);
    Ok(())
}

fn verify_invalidated(
    locked: &LockedAccount,
    open: &UnlockedAccount,
    choice: &rs_pass_ffi::CredentialSelection,
) -> TestResult {
    let target = web("https://example.test");
    assert!(locked.stale());
    assert_eq!(locked.suggestions(&target), []);
    assert_eq!(locked.identities(), []);
    assert_eq!(locked.search("Mail"), []);
    assert_eq!(open.suggestions(&target)?, []);
    assert_eq!(open.search("Mail")?, []);
    assert!(open.login(choice, &target).is_err());
    assert!(
        open.login_save(
            "https://example.test",
            "eve",
            "new".into(),
            None,
            None,
            None
        )
        .is_err()
    );

    Ok(())
}

#[test]
fn cached_mobile_accounts_hide_travel_vaults_and_recover_unsynced_login() -> TestResult {
    let dir = tempfile::tempdir()?;
    let data = dir.path().to_str().expect("UTF-8 test directory");
    let (personal, _) =
        Vault::create_for_tests(&dir.path().join("vault.rspass"), &SecretString::from("pw"))?;
    let mut work = personal.create_vault(personal.kek(), dir.path(), "Work")?;
    let item = login(
        "Synthetic",
        "https://example.test",
        "test",
        "synthetic-password",
    );
    let (vault_id, item_id) = (work.id().to_string(), item.id.to_string());
    work.put(item)?;
    let key = SuggestKey::generate()?;
    work.store_locked_index(dir.path(), &key)?;
    let unlocked = UnlockedAccount::with_kek(data.into(), personal.kek().to_bytes().to_vec())?;
    let locked = LockedAccount::open(data, key.to_bytes().to_vec())?;
    let target = web("https://example.test");
    assert_eq!(locked.identities().len(), 1);
    unlocked.login(&pick(&vault_id, &item_id, "test"), &target)?;
    let activity = work.human_activity()?;
    assert_eq!(activity[0].action, ActivityAction::Filled);
    assert_eq!(activity[0].source, ActivitySource::MobileAutofill);

    travel::enable(dir.path(), personal.kek(), &[work.id()])?;
    assert!(locked.stale());
    assert_eq!(locked.search("Synthetic").len(), 0);
    assert_eq!(locked.identities().len(), 0);
    assert_eq!(locked.suggestions(&target).len(), 0);
    assert_eq!(unlocked.suggestions(&target)?.len(), 0);
    assert!(matches!(
        unlocked.login(&pick(&vault_id, &item_id, "test"), &target),
        Err(FfiError::NotFound)
    ));
    let new = UnlockedAccount::with_kek(data.into(), personal.kek().to_bytes().to_vec())?;
    assert_eq!(new.search("Synthetic")?.len(), 0);

    travel::disable(dir.path(), personal.kek())?;
    let recovered = UnlockedAccount::with_kek(data.into(), personal.kek().to_bytes().to_vec())?;
    assert_eq!(
        recovered
            .login(&pick(&vault_id, &item_id, "test"), &target)?
            .password,
        "synthetic-password"
    );
    travel::enable(dir.path(), personal.kek(), &[personal.id(), work.id()])?;
    assert_eq!(recovered.search("Synthetic")?.len(), 0);
    let empty = UnlockedAccount::with_kek(data.into(), personal.kek().to_bytes().to_vec())?;
    assert_eq!(empty.suggestions(&target)?.len(), 0);
    assert!(matches!(
        empty.login(&pick(&vault_id, &item_id, "test"), &target),
        Err(FfiError::NotFound)
    ));
    travel::disable(dir.path(), personal.kek())?;
    Ok(())
}

#[test]
fn unavailable_personal_never_redirects_a_save_to_a_shared_vault() -> TestResult {
    for hidden in [true, false] {
        for count in 0..=2 {
            personal_targets(hidden, count)?;
        }
    }
    Ok(())
}

fn personal_targets(hidden: bool, count: usize) -> TestResult {
    use rs_pass_vault::Scope;
    let dir = tempfile::tempdir()?;
    let data = dir.path().to_str().ok_or("test path")?;
    let path = dir.path().join("vault.rspass");
    let (personal, _) = Vault::create_for_tests(&path, &SecretString::from("pw"))?;
    let kek = &Kek::from_bytes(&personal.kek().to_bytes());
    let mut shared = Vec::new();
    for name in ["Family", "Work"].into_iter().take(count) {
        let v = personal.create_vault(kek, dir.path(), name)?;
        shared.push((name, v.id()));
    }
    let url = "https://example.test";
    let open = || UnlockedAccount::with_kek(data.into(), kek.to_bytes().to_vec());
    let check = |account: &UnlockedAccount| account.login_check(url, "ann", "new".into());
    let first = check(&open()?)?;
    assert_eq!(first.vaults[0].vault_id, personal.id().to_string());
    assert!(first.vaults[0].personal);
    let absent = dir.path().join("absent");
    if hidden {
        travel::enable(dir.path(), kek, &[personal.id()])?;
    } else {
        drop(personal);
        std::fs::rename(&path, &absent)?;
    }
    if !hidden && count == 0 {
        assert!(open().is_err());
    } else {
        let provider = open()?;
        let targets = check(&provider)?.vaults;
        assert_eq!(targets.len(), count);
        let request = || super::passkey::creation("example.test", "ann");
        assert_eq!(provider.passkey_place(request())?.vaults, targets);
        for (row, (name, id)) in targets.iter().zip(&shared) {
            assert_eq!(row.name, *name);
            assert_eq!(row.vault_id, id.to_string());
            assert!(!row.personal);
        }
        assert!(matches!(
            provider.login_save(url, "ann", "new".into(), None, None, None),
            Err(FfiError::NotFound)
        ));
        assert!(matches!(
            provider.passkey_create(request(), None, None),
            Err(FfiError::NotFound)
        ));
        if let Some(chosen) = targets.last() {
            let vault = Some(chosen.vault_id.clone());
            provider.login_save(url, "ann", "new".into(), None, vault.clone(), None)?;
            provider.passkey_create(request(), vault, None)?;
        }
    }
    if hidden {
        travel::disable(dir.path(), kek)?;
    } else {
        std::fs::rename(&absent, &path)?;
    }
    assert!(
        Vault::unlock_with_key(&path, kek)?
            .items(Scope::All)?
            .is_empty()
    );
    for (i, (_, id)) in shared.into_iter().enumerate() {
        let db = Vault::unlock_with_key(&rs_pass_vault::vault_path_in(dir.path(), id), kek)?;
        let items = db.items(Scope::All)?;
        assert_eq!(items.len(), if i + 1 == count { 2 } else { 0 });
        if i + 1 == count {
            assert_eq!(db.active_passkey_items(None)?.len(), 1);
        }
    }
    Ok(())
}
