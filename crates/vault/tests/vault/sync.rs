//! Two devices syncing one vault through a shared folder.

use std::path::PathBuf;

use rs_pass_crypto::SecretKey;
use rs_pass_model::{DeviceId, Item, ItemId, ItemKind, Login, SecretText, Timestamp, VaultId};
use rs_pass_vault::{Error, Result, Scope, Vault};
use secrecy::SecretString;

struct Setup {
    dir: tempfile::TempDir,
    password: SecretString,
    secret_key: SecretKey,
}

impl Setup {
    fn folder(&self) -> PathBuf {
        self.dir.path().join("shared")
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// Device A creates and attaches; device B joins.
    fn two_devices() -> Result<(Self, Vault, Vault)> {
        let dir = tempfile::tempdir().map_err(|e| Error::KeyStore(e.to_string()))?;
        let password = SecretString::from("correct horse");
        let (mut a, kit) = Vault::create_for_tests(&dir.path().join("a.rspass"), &password)?;
        let setup = Self {
            dir,
            password,
            secret_key: kit.secret_key,
        };
        std::fs::create_dir_all(setup.folder()).map_err(|e| Error::KeyStore(e.to_string()))?;
        a.sync_attach(&setup.folder())?;
        a.sync_now()?;
        let b = Vault::join(
            &setup.folder(),
            &setup.path("b.rspass"),
            &setup.password,
            &setup.secret_key,
        )?;
        Ok((setup, a, b))
    }

    fn join(&self, name: &str) -> Result<Vault> {
        Vault::join(
            &self.folder(),
            &self.path(name),
            &self.password,
            &self.secret_key,
        )
    }
}

fn login(vault: VaultId, title: &str, password: &str) -> Item {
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
            username: Some("alice".into()),
            password: Some(SecretText::from(password.to_owned())),
            ..Login::default()
        }),
    }
}

fn password(item: &Item) -> Option<&str> {
    match &item.kind {
        ItemKind::Login(l) => l.password.as_ref().map(SecretText::expose),
        _ => None,
    }
}

#[test]
fn competing_first_run_folder_joins_preserve_the_winning_vault() -> Result<()> {
    let (setup, owner, _) = Setup::two_devices()?;
    let start = std::sync::Barrier::new(3);
    let joins = std::thread::scope(|scope| {
        let join = || {
            start.wait();
            setup.join("competing.rspass")
        };
        let first = scope.spawn(join);
        let second = scope.spawn(join);
        start.wait();
        [
            first.join().expect("first join"),
            second.join().expect("second join"),
        ]
    });
    let ([Ok(winner), Err(loser)] | [Err(loser), Ok(winner)]) = joins else {
        panic!("expected one successful join and one refusal");
    };
    let path = setup.path("competing.rspass");
    assert!(matches!(loser, Error::Exists(p) if p == path));
    drop(winner);
    let reopened = Vault::unlock(&path, &setup.password, &setup.secret_key)?;
    assert_eq!(reopened.id(), owner.id());
    Ok(())
}

fn set_password(vault: &mut Vault, id: ItemId, value: &str) -> Result<()> {
    let mut item = vault.get(id)?;
    if let ItemKind::Login(l) = &mut item.kind {
        l.password = Some(SecretText::from(value.to_owned()));
    }
    vault.put(item)
}

/// Shared item created on A and pulled by B.
fn shared_item(a: &mut Vault, b: &mut Vault) -> Result<ItemId> {
    let item = login(a.id(), "Mail", "p0");
    let id = item.id;
    a.put(item)?;
    a.sync_now()?;
    b.sync_now()?;
    Ok(id)
}

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config::with_cases(12))]
    #[test]
    fn checkpoint_and_full_replay_converge_with_different_delivery_orders(
        owner_first in proptest::bool::ANY,
        editor_first in proptest::bool::ANY,
        repetitions in 1u8..5,
    ) {
        checkpoint_convergence(owner_first, editor_first, repetitions)?;
    }
}

fn checkpoint_convergence(owner_first: bool, editor_first: bool, repetitions: u8) -> Result<()> {
    let (setup, mut owner, mut other) = Setup::two_devices()?;
    let id = shared_item(&mut owner, &mut other)?;
    for revision in 0..repetitions {
        set_password(&mut owner, id, &format!("before-{revision}"))?;
    }
    let purge = login(owner.id(), "purge", "unused");
    let purged = purge.id;
    owner.put(purge)?;
    owner.trash(purged)?;
    owner.purge(purged)?;
    let secondary = login(other.id(), "Second", "previous");
    let secondary_id = secondary.id;
    other.put(secondary)?;
    if owner_first {
        owner.sync_now()?;
        other.sync_now()?;
    } else {
        other.sync_now()?;
    }
    owner.compact_sync()?;
    set_password(&mut owner, id, "owner tail")?;
    let mut edited = owner.get(secondary_id)?;
    if let ItemKind::Login(login) = &mut edited.kind {
        login.username = Some("owner tail".to_owned());
    }
    owner.put(edited)?;
    set_password(&mut other, secondary_id, "other tail")?;
    if editor_first {
        other.sync_now()?;
        owner.sync_now()?;
    } else {
        owner.sync_now()?;
        other.sync_now()?;
    }
    let checkpoint = setup.join("checkpoint.rspass")?;
    assert_eq!(checkpoint.history(id)?.len(), 1);
    assert!(checkpoint.get(purged).is_err());
    assert_eq!(owner.history(id)?.len(), usize::from(repetitions) + 1);

    // A broken advertisement cannot replace the original signed history.
    let folder = rs_pass_sync_client::FolderTransport::open(&setup.folder(), owner.id())?;
    let mut join = folder.read_join()?.ok_or(Error::Format)?;
    let locator = join.checkpoint.as_mut().ok_or(Error::Format)?;
    locator.frame.hash[0] ^= 1;
    folder.replace_join(&join)?;
    let replay = setup.join("replay.rspass")?;
    assert_eq!(replay.history(id)?.len(), owner.history(id)?.len());
    for id in [id, secondary_id] {
        assert_eq!(password(&checkpoint.get(id)?), password(&replay.get(id)?));
    }
    let actual = checkpoint.get(secondary_id)?;
    assert_eq!(password(&actual), Some("other tail"));
    let ItemKind::Login(merged) = actual.kind else {
        return Err(Error::Format);
    };
    assert_eq!(merged.username.as_deref(), Some("owner tail"));
    assert!(replay.get(purged).is_err());
    assert_eq!(
        checkpoint.list(Scope::Active)?.len(),
        replay.list(Scope::Active)?.len()
    );
    Ok(())
}

#[test]
fn joined_device_receives_existing_items() -> Result<()> {
    let (setup, mut a, _) = Setup::two_devices()?;
    a.put(login(a.id(), "Bank", "s3cret"))?;
    assert_eq!(a.sync_now()?.pushed, 1);
    let mut c = Vault::join(
        &setup.folder(),
        &setup.path("c.rspass"),
        &setup.password,
        &setup.secret_key,
    )?;
    let titles: Vec<String> = c
        .list(Scope::Active)?
        .into_iter()
        .map(|t| t.title)
        .collect();
    assert_eq!(titles, ["Bank"]);
    assert_eq!(c.sync_now()?.pulled, 0);
    assert_eq!(c.devices()?.len(), 3);
    Ok(())
}

#[test]
fn concurrent_edits_of_different_fields_both_survive() -> Result<()> {
    let (_setup, mut a, mut b) = Setup::two_devices()?;
    let id = shared_item(&mut a, &mut b)?;
    let mut on_a = a.get(id)?;
    on_a.title = "Mail (work)".into();
    a.put(on_a)?;
    set_password(&mut b, id, "from-b")?;
    a.sync_now()?;
    let report = b.sync_now()?;
    assert_eq!(report.conflicts.len(), 0);
    a.sync_now()?;
    let (ia, ib) = (a.get(id)?, b.get(id)?);
    assert_eq!(
        (ia.title.as_str(), password(&ia)),
        ("Mail (work)", Some("from-b"))
    );
    assert_eq!(
        (ib.title.as_str(), password(&ib)),
        ("Mail (work)", Some("from-b"))
    );
    Ok(())
}

#[test]
fn concurrent_password_edits_conflict_and_keep_loser_in_history() -> Result<()> {
    let (_setup, mut a, mut b) = Setup::two_devices()?;
    let id = shared_item(&mut a, &mut b)?;
    set_password(&mut a, id, "from-a")?;
    set_password(&mut b, id, "from-b")?;
    a.sync_now()?;
    let report = b.sync_now()?;
    assert!(report.conflicts.iter().any(|c| c.item == id && c.secret));
    a.sync_now()?;
    let winner = password(&a.get(id)?).map(str::to_owned);
    assert_eq!(winner.as_deref(), password(&b.get(id)?));
    let loser = if winner.as_deref() == Some("from-a") {
        "from-b"
    } else {
        "from-a"
    };
    for vault in [&a, &b] {
        let history = vault.history(id)?;
        assert!(
            history.iter().any(|r| password(&r.item) == Some(loser)),
            "loser kept"
        );
    }
    Ok(())
}

#[test]
fn purging_the_last_published_item_is_delivered_to_a_peer() -> Result<()> {
    let (_setup, mut a, mut b) = Setup::two_devices()?;
    let id = shared_item(&mut a, &mut b)?;
    a.trash(id)?;
    a.sync_now()?;
    b.sync_now()?;
    a.purge(id)?;
    assert_eq!(a.sync_now()?.pushed, 1);
    assert_eq!(b.sync_now()?.pulled, 1);
    assert!(matches!(b.get(id), Err(Error::NotFound(_))));
    Ok(())
}

#[test]
fn trash_and_purge_propagate() -> Result<()> {
    let (_setup, mut a, mut b) = Setup::two_devices()?;
    let id = shared_item(&mut a, &mut b)?;
    a.trash(id)?;
    a.sync_now()?;
    b.sync_now()?;
    assert!(b.list(Scope::Trash)?.iter().any(|t| t.id == id));
    b.purge(id)?;
    b.sync_now()?;
    // A edits the item before it learns of the purge: purge still wins on both.
    let mut stale = a.get(id)?;
    stale.title = "late edit".into();
    a.put(stale)?;
    a.sync_now()?;
    b.sync_now()?;
    assert!(matches!(a.get(id), Err(Error::NotFound(_))));
    assert!(matches!(b.get(id), Err(Error::NotFound(_))));
    assert_eq!(a.list(Scope::All)?.len(), 0);
    Ok(())
}

#[test]
fn reopened_vault_verifies_merged_records() -> Result<()> {
    let (setup, mut a, mut b) = Setup::two_devices()?;
    let id = shared_item(&mut a, &mut b)?;
    set_password(&mut b, id, "x")?;
    b.sync_now()?;
    a.sync_now()?;
    drop(a);
    let a = Vault::unlock(&setup.path("a.rspass"), &setup.password, &setup.secret_key)?;
    assert_eq!(password(&a.get(id)?), Some("x"));
    let devices = a.devices()?;
    assert_eq!(devices.iter().filter(|d| d.current).count(), 1);
    assert_eq!(devices.len(), 2);
    Ok(())
}

#[test]
fn tampered_peer_log_is_reported_not_applied() -> Result<()> {
    let (setup, mut a, mut b) = Setup::two_devices()?;
    b.put(login(b.id(), "From B", "pw"))?;
    b.sync_now()?;
    let b_device = b.devices()?.into_iter().find(|d| d.current).map(|d| d.id);
    let log = setup
        .folder()
        .join(a.id().to_string())
        .join("devices")
        .join(format!("{}.log", b_device.ok_or(Error::NotAttached)?));
    let mut bytes = std::fs::read(&log).map_err(|e| Error::KeyStore(e.to_string()))?;
    let at = bytes.len() - 80;
    if let Some(byte) = bytes.get_mut(at) {
        *byte ^= 1;
    }
    std::fs::write(&log, bytes).map_err(|e| Error::KeyStore(e.to_string()))?;
    let report = a.sync_now()?;
    assert_eq!(report.errors.len(), 1);
    assert!(matches!(
        report.errors.first(),
        Some((_, Error::Proto(rs_pass_sync_proto::Error::Signature)))
    ));
    assert_eq!(a.list(Scope::Active)?.len(), 0);
    Ok(())
}

#[test]
fn wrong_secret_key_cannot_join_and_unattached_cannot_sync() -> Result<()> {
    let (setup, _a, _b) = Setup::two_devices()?;
    let other = SecretKey::generate()?;
    let joined = Vault::join(
        &setup.folder(),
        &setup.path("x.rspass"),
        &setup.password,
        &other,
    );
    assert!(matches!(joined, Err(Error::Unlock)));
    let (mut lonely, _) = Vault::create_for_tests(&setup.path("lonely.rspass"), &setup.password)?;
    assert!(matches!(lonely.sync_now(), Err(Error::NotAttached)));
    Ok(())
}

#[test]
fn restored_old_vault_file_is_refused_until_accepted_then_sync_restores_newer_items() -> Result<()>
{
    use rs_pass_vault::MemorySecretKeyStore;
    use std::sync::Arc;

    struct Shared(Arc<MemorySecretKeyStore>);
    impl rs_pass_vault::SecretKeyStore for Shared {
        fn load(&self, v: VaultId) -> Result<Option<SecretKey>> {
            self.0.load(v)
        }
        fn save(&self, v: VaultId, k: &SecretKey) -> Result<()> {
            self.0.save(v, k)
        }
        fn forget(&self, v: VaultId) -> Result<()> {
            self.0.forget(v)
        }
        fn load_head(&self, v: VaultId) -> Result<Option<rs_pass_model::Hlc>> {
            self.0.load_head(v)
        }
        fn save_head(&self, v: VaultId, h: rs_pass_model::Hlc) -> Result<()> {
            self.0.save_head(v, h)
        }
    }

    let (setup, mut a, _b) = Setup::two_devices()?;
    let heads = Arc::new(MemorySecretKeyStore::default());
    a.guard_rollback(Box::new(Shared(Arc::clone(&heads))), false)?;
    let path = setup.path("a.rspass");
    let backup = setup.path("a.backup");
    a.put(login(a.id(), "Old", "1"))?;
    drop(a);
    std::fs::copy(&path, &backup).map_err(|e| Error::KeyStore(e.to_string()))?;

    let mut a = Vault::unlock(&path, &setup.password, &setup.secret_key)?;
    a.guard_rollback(Box::new(Shared(Arc::clone(&heads))), false)?;
    a.put(login(a.id(), "Newer", "2"))?;
    a.sync_now()?;
    drop(a);
    std::fs::copy(&backup, &path).map_err(|e| Error::KeyStore(e.to_string()))?;

    let mut a = Vault::unlock(&path, &setup.password, &setup.secret_key)?;
    let refused = a.guard_rollback(Box::new(Shared(Arc::clone(&heads))), false);
    assert!(matches!(refused, Err(Error::Rollback { .. })));
    a.guard_rollback(Box::new(Shared(Arc::clone(&heads))), true)?;
    assert!(!a.list(Scope::Active)?.iter().any(|t| t.title == "Newer"));
    a.sync_now()?;
    let titles: Vec<String> = a
        .list(Scope::Active)?
        .into_iter()
        .map(|t| t.title)
        .collect();
    assert!(titles.contains(&"Newer".to_owned()), "{titles:?}");
    Ok(())
}

#[test]
fn join_file_forged_by_folder_writer_is_refused() -> Result<()> {
    let (setup, a, _b) = Setup::two_devices()?;
    let join_path = setup.folder().join(a.id().to_string()).join("vault.join");
    let bytes = std::fs::read(&join_path).map_err(|e| Error::KeyStore(e.to_string()))?;
    let mut forged = rs_pass_sync_proto::JoinInfo::from_cbor(&bytes)?;
    // Attacker swaps in their own index key wrap but cannot re-sign.
    forged.wrapped_index_key = vec![0; forged.wrapped_index_key.len()];
    std::fs::write(&join_path, forged.to_cbor()?).map_err(|e| Error::KeyStore(e.to_string()))?;
    let joined = Vault::join(
        &setup.folder(),
        &setup.path("c.rspass"),
        &setup.password,
        &setup.secret_key,
    );
    assert!(matches!(joined, Err(Error::FolderMismatch)), "{joined:?}");
    Ok(())
}

#[test]
fn revoked_device_changes_are_refused_and_others_converge() -> Result<()> {
    let (setup, mut a, mut b) = Setup::two_devices()?;
    let mut c = setup.join("c.rspass")?;
    let id = shared_item(&mut a, &mut b)?;
    c.sync_now()?;
    a.sync_now()?;
    let c_id = current_device(&c)?;

    // C changes something before A revokes it: accepted. Then A revokes C.
    set_password(&mut c, id, "before-revoke")?;
    c.sync_now()?;
    a.sync_now()?;
    let join_path = setup.folder().join(a.id().to_string()).join("vault.join");
    let stale_join = std::fs::read(&join_path).map_err(|e| Error::KeyStore(e.to_string()))?;
    a.revoke_device(c_id)?;
    // C sees a stale copy of the folder (sync tool lag) and keeps editing and pushing.
    let fresh_join = std::fs::read(&join_path).map_err(|e| Error::KeyStore(e.to_string()))?;
    std::fs::write(&join_path, &stale_join).map_err(|e| Error::KeyStore(e.to_string()))?;
    set_password(&mut c, id, "after-revoke")?;
    c.put(login(c.id(), "Planted", "x"))?;
    c.sync_now()?;
    std::fs::write(&join_path, &fresh_join).map_err(|e| Error::KeyStore(e.to_string()))?;

    let ra = a.sync_now()?;
    assert!(ra.refused_frames >= 2, "{ra:?}");
    let rb = b.sync_now()?;
    assert!(rb.refused_frames >= 2, "{rb:?}");
    for vault in [&a, &b] {
        assert_without_revoked_changes(vault, id)?;
        assert!(vault.devices()?.iter().any(|d| d.id == c_id && d.revoked));
    }
    // The revoked device learns of it, stops syncing, keeps its local copy.
    assert!(matches!(c.sync_now(), Err(Error::Revoked)));
    assert_eq!(password(&c.get(id)?), Some("after-revoke"));
    // A device joining later sees the revocation from the join file.
    let mut d = setup.join("d.rspass")?;
    d.sync_now()?;
    assert_without_revoked_changes(&d, id)?;
    assert!(matches!(
        a.revoke_device(current_device(&a)?),
        Err(Error::CannotRevoke(_))
    ));
    Ok(())
}

#[test]
fn restored_vault_pins_its_own_signed_folder_history_before_writing() -> Result<()> {
    let io = |e: std::io::Error| Error::KeyStore(e.to_string());
    let (setup, mut a, mut b) = Setup::two_devices()?;
    let who = current_device(&a)?;
    let log = setup
        .folder()
        .join(a.id().to_string())
        .join("devices")
        .join(format!("{who}.log"));
    let local = setup.path("a.rspass");
    let branch = setup.path("branch.rspass");
    rs_pass_vault::backup(&local, &branch)?;
    let short = std::fs::read(&log).map_err(io)?;
    a.put(login(a.id(), "saved before backup", "p"))?;
    a.sync_now()?;
    let good = std::fs::read(&log).map_err(io)?;
    let backup = setup.path("backup.rspass");
    rs_pass_vault::backup(&local, &backup)?;
    drop(a);
    rs_pass_vault::restore(&backup, &local)?;
    let mut restored = Vault::unlock(&local, &setup.password, &setup.secret_key)?;
    let offline = login(restored.id(), "created while offline", "p");
    let pending = offline.id;
    restored.put(offline)?;

    std::fs::remove_file(&log).map_err(io)?;
    assert!(matches!(
        restored.sync_now(),
        Err(Error::Proto(rs_pass_sync_proto::Error::Rollback))
    ));
    std::fs::write(&log, &short).map_err(io)?;
    assert!(matches!(
        restored.sync_now(),
        Err(Error::Proto(rs_pass_sync_proto::Error::Rollback))
    ));

    // An older copy of the same device produced a different, correctly signed second frame.
    let mut other = Vault::unlock(&branch, &setup.password, &setup.secret_key)?;
    other.put(login(other.id(), "other history", "p"))?;
    other.sync_now()?;
    let fork = std::fs::read(&log).map_err(io)?;
    assert!(matches!(
        restored.sync_now(),
        Err(Error::Proto(rs_pass_sync_proto::Error::Fork))
    ));
    assert_eq!(std::fs::read(&log).map_err(io)?, fork);
    assert_eq!(restored.list(Scope::All)?.len(), 2);
    std::fs::write(&log, good).map_err(io)?;
    assert_eq!(restored.sync_now()?.pushed, 1);
    assert_eq!(b.sync_now()?.pulled, 2);
    assert_eq!(b.get(pending)?.title, "created while offline");
    Ok(())
}

fn current_device(vault: &Vault) -> Result<DeviceId> {
    vault
        .devices()?
        .into_iter()
        .find(|d| d.current)
        .map(|d| d.id)
        .ok_or(Error::NotAttached)
}

/// The item keeps the change from before the revocation and its history from before the key
/// rotation; the item the revoked device planted is absent.
fn assert_without_revoked_changes(vault: &Vault, id: ItemId) -> Result<()> {
    assert_eq!(password(&vault.get(id)?), Some("before-revoke"));
    assert!(
        vault
            .history(id)?
            .iter()
            .any(|r| password(&r.item) == Some("p0"))
    );
    assert!(!vault.list(Scope::All)?.iter().any(|t| t.title == "Planted"));
    Ok(())
}

#[test]
fn entries_of_a_refused_join_file_are_not_stored() -> Result<()> {
    use rs_pass_sync_proto::membership::{Entry, MemberKey, Op};
    let (setup, mut a, _b) = Setup::two_devices()?;
    let join_path = setup.folder().join(a.id().to_string()).join("vault.join");
    let bytes = std::fs::read(&join_path).map_err(|e| Error::KeyStore(e.to_string()))?;
    let mut forged = rs_pass_sync_proto::JoinInfo::from_cbor(&bytes)?;
    let stranger = rs_pass_crypto::UserKeyset::generate()?;
    let genesis = Entry::sign(
        stranger.signing_key(),
        a.id(),
        Vec::new(),
        [9; 16],
        Op::Genesis(MemberKey {
            user_id: [9; 16],
            public: stranger.public_key()?,
        }),
        Timestamp(1),
    )?;
    forged.entries.push(genesis);
    std::fs::write(&join_path, forged.to_cbor()?).map_err(|e| Error::KeyStore(e.to_string()))?;
    assert!(matches!(a.sync_now(), Err(Error::FolderMismatch)));
    let db = rusqlite::Connection::open(setup.path("a.rspass"))
        .map_err(|e| Error::KeyStore(e.to_string()))?;
    let stored: i64 = db
        .query_row("SELECT COUNT(*) FROM membership", [], |r| r.get(0))
        .map_err(|e| Error::KeyStore(e.to_string()))?;
    assert_eq!(stored, 0);
    Ok(())
}

#[test]
fn attachments_sync_with_field_edits_and_restore_from_history() -> Result<()> {
    let (_setup, mut a, mut b) = Setup::two_devices()?;
    let id = shared_item(&mut a, &mut b)?;
    let bytes = (0u8..=255).cycle().take(310_000).collect::<Vec<_>>();
    let name = "document.pdf";
    let stale = a.get(id)?;
    a.add_attachment(id, name.into(), bytes.clone().into())?;
    // A form loaded before the file picker completed still preserves the file.
    a.put(stale)?;
    set_password(&mut b, id, "new")?;
    a.sync_now()?;
    b.sync_now()?;
    a.sync_now()?;
    for vault in [&a, &b] {
        let item = vault.get(id)?;
        assert_eq!(password(&item), Some("new"));
        assert_eq!(
            item.attachments
                .get(name)
                .map(rs_pass_model::SecretBytes::expose),
            Some(bytes.as_slice())
        );
        assert!(
            !item
                .index_tier()
                .to_cbor()?
                .windows(name.len())
                .any(|w| w == name.as_bytes())
        );
    }
    b.remove_attachment(id, name)?;
    assert!(b.get(id)?.attachments.is_empty());
    let revision = b
        .history(id)?
        .into_iter()
        .find(|r| r.item.attachments.get(name).is_some())
        .ok_or(Error::Format)?;
    b.restore_revision(id, revision.hlc)?;
    assert_eq!(
        b.get(id)?
            .attachments
            .get(name)
            .map(rs_pass_model::SecretBytes::expose),
        Some(bytes.as_slice())
    );
    Ok(())
}

#[test]
fn reclamation_waits_for_offline_device_and_restores_the_original_author() -> Result<()> {
    let (setup, mut owner, mut other) = Setup::two_devices()?;
    let item = shared_item(&mut owner, &mut other)?;
    let owner_id = owner
        .devices()?
        .into_iter()
        .find(|d| d.current)
        .ok_or(Error::Format)?
        .id;
    let log = setup
        .folder()
        .join(owner.id().to_string())
        .join("devices")
        .join(format!("{owner_id}.log"));
    let backup = setup.path("before-prune.rspass");
    rs_pass_vault::backup(&setup.path("a.rspass"), &backup)?;
    for revision in 0..5 {
        set_password(&mut owner, item, &format!("revision {revision}"))?;
    }
    owner.compact_sync()?;
    let before = std::fs::metadata(&log)
        .map_err(|e| Error::KeyStore(e.to_string()))?
        .len();
    assert!(owner.reclaim_sync().is_err());
    assert_eq!(
        std::fs::metadata(&log)
            .map_err(|e| Error::KeyStore(e.to_string()))?
            .len(),
        before
    );

    other.sync_now()?;
    other.sync_now()?;
    assert!(owner.reclaim_sync()?);
    let after = std::fs::metadata(&log)
        .map_err(|e| Error::KeyStore(e.to_string()))?
        .len();
    assert!(after < before);
    let fresh = setup.join("after-prune.rspass")?;
    assert_eq!(password(&fresh.get(item)?), Some("revision 4"));
    drop(fresh);

    set_password(&mut owner, item, "after prune")?;
    owner.sync_now()?;
    drop(owner);
    rs_pass_vault::restore(&backup, &setup.path("a.rspass"))?;
    let mut owner = Vault::unlock(&setup.path("a.rspass"), &setup.password, &setup.secret_key)?;
    let offline = login(owner.id(), "Offline", "unsent");
    let offline_id = offline.id;
    owner.put(offline)?;
    owner.sync_now()?;
    other.sync_now()?;
    assert_eq!(password(&owner.get(item)?), Some("after prune"));
    assert_eq!(password(&other.get(offline_id)?), Some("unsent"));
    Ok(())
}
