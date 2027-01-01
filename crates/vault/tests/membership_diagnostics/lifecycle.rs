use rs_pass_model::{Item, ItemId, ItemKind, Note, SecretText, Timestamp, VaultId};
use rs_pass_vault::{Error, Result, Role, Scope, Vault};

use super::{Accounts, CAPTURE_LOCK, Capture, PRIVATE, STORAGE_DETAIL, assert_events};

#[test]
fn folder_join_keeps_membership_checks_and_existing_destination_errors() -> Result<()> {
    let _lock = CAPTURE_LOCK.lock().expect("capture lock");
    let mut accounts = Accounts::new()?;
    let item = note(accounts.owner.id());
    let id = item.id;
    accounts.owner.put(item)?;
    accounts.owner.sync_now()?;
    let capture = Capture::default();
    let dispatch = capture.dispatch();
    tracing::dispatcher::with_default(&dispatch, || -> Result<()> {
        assert!(matches!(accounts.join(), Err(Error::NotMember)));
        let joined_path = accounts.dir.path().join("joined.rspass");
        assert!(!joined_path.exists());
        accounts
            .owner
            .share(accounts.member.member_key(), Role::Editor)?;
        accounts.owner.sync_now()?;
        let joined = accounts.join()?;
        assert_eq!(joined.get(id)?.title, PRIVATE);
        assert_eq!(joined.sync_folder()?, Some(accounts.folder.clone()));
        assert!(matches!(accounts.join(), Err(Error::Exists(path)) if path == joined_path));
        Ok(())
    })?;
    let text = capture.text();
    assert_events(
        &text,
        &[
            ("join_shared", "started", None),
            ("join_shared", "failed", Some("not_member")),
            ("share", "started", None),
            ("share", "succeeded", None),
            ("join_shared", "started", None),
            ("join_shared", "succeeded", None),
            ("join_shared", "started", None),
            ("join_shared", "failed", Some("exists")),
        ],
    );
    accounts.assert_private(&text);
    assert!(!text.contains(&id.to_string()));
    Ok(())
}

#[test]
fn recreation_retains_history_trash_and_members_with_nested_invitation_events() -> Result<()> {
    let _lock = CAPTURE_LOCK.lock().expect("capture lock");
    let mut accounts = Accounts::new()?;
    let id = add_history_and_trash(&mut accounts.owner)?;
    accounts
        .owner
        .share(accounts.member.member_key(), Role::Editor)?;
    accounts.owner.sync_now()?;
    let mut member = accounts.join()?;
    let capture = Capture::default();
    tracing::dispatcher::with_default(&capture.dispatch(), || -> Result<()> {
        assert!(matches!(
            member.recreate(&accounts.member_kek, accounts.dir.path()),
            Err(Error::NotOwner)
        ));
        let recreated = accounts
            .owner
            .recreate(&accounts.owner_kek, accounts.dir.path())?;
        assert_ne!(recreated.vault.id(), accounts.owner.id());
        assert_eq!(recreated.items, 1);
        assert_eq!(
            recreated.members,
            [(accounts.member.member_key(), Role::Editor)]
        );
        assert_eq!(recreated.vault.list(Scope::All)?.len(), 1);
        assert_eq!(recreated.vault.get(id)?.title, format!("{PRIVATE}-edited"));
        assert!(recreated.vault.get(id)?.deleted_at.is_some());
        assert_eq!(recreated.vault.history(id)?.len(), 1);
        assert_eq!(recreated.vault.history(id)?[0].item.title, PRIVATE);
        assert!(recreated.vault.members()?.iter().any(|entry| {
            entry.key == accounts.member.member_key()
                && entry.role == Role::Editor
                && !entry.removed
        }));
        assert_eq!(recreated.vault.sync_folder()?, None);
        assert_eq!(accounts.owner.sync_folder()?, None);
        assert_eq!(accounts.owner.archived_to()?, Some(recreated.vault.id()));
        assert_eq!(accounts.owner.name()?, format!("{PRIVATE} (archived)"));
        assert!(matches!(
            accounts.owner.put(note(accounts.owner.id())),
            Err(Error::ReadOnly)
        ));
        assert!(matches!(
            accounts
                .owner
                .recreate(&accounts.owner_kek, accounts.dir.path()),
            Err(Error::ReadOnly)
        ));
        Ok(())
    })?;
    let text = capture.text();
    assert_events(
        &text,
        &[
            ("recreate", "started", None),
            ("recreate", "failed", Some("not_owner")),
            ("recreate", "started", None),
            ("share", "started", None),
            ("share", "succeeded", None),
            ("recreate", "succeeded", None),
            ("recreate", "started", None),
            ("recreate", "failed", Some("read_only")),
        ],
    );
    accounts.assert_private(&text);
    assert!(!text.contains(&id.to_string()));
    Ok(())
}

#[test]
fn recreation_failure_retains_created_replacement_archive_and_original_storage_error() -> Result<()>
{
    let _lock = CAPTURE_LOCK.lock().expect("capture lock");
    let mut accounts = Accounts::new()?;
    let id = add_history_and_trash(&mut accounts.owner)?;
    accounts
        .owner
        .share(accounts.member.member_key(), Role::Viewer)?;
    let connection = rusqlite::Connection::open(&accounts.owner_path)?;
    connection.execute_batch(
        "CREATE TRIGGER refuse_archive_rename BEFORE UPDATE ON meta
         WHEN NEW.key = 'vault.name'
         BEGIN SELECT RAISE(ABORT, 'private-membership-storage-payload'); END;",
    )?;
    let capture = Capture::default();
    let result = tracing::dispatcher::with_default(&capture.dispatch(), || {
        accounts
            .owner
            .recreate(&accounts.owner_kek, accounts.dir.path())
    });
    assert!(
        matches!(result, Err(Error::Storage(rusqlite::Error::SqliteFailure(_, Some(ref detail)))) if detail == STORAGE_DETAIL)
    );
    // Rename follows detach and archive: a warning must not imply their rollback.
    let replacement = accounts.owner.archived_to()?.ok_or(Error::Format)?;
    assert_eq!(accounts.owner.sync_folder()?, None);
    assert_eq!(accounts.owner.name()?, PRIVATE);
    let path = rs_pass_vault::vault_path_in(accounts.dir.path(), replacement);
    assert!(path.is_file());
    let copied = Vault::unlock_with_key(&path, &accounts.owner_kek)?;
    assert_eq!(copied.get(id)?.title, format!("{PRIVATE}-edited"));
    assert!(copied.get(id)?.deleted_at.is_some());
    assert_eq!(copied.history(id)?.len(), 1);
    assert!(copied.members()?.iter().any(|entry| {
        entry.key == accounts.member.member_key() && entry.role == Role::Viewer && !entry.removed
    }));
    let text = capture.text();
    assert_events(
        &text,
        &[
            ("recreate", "started", None),
            ("share", "started", None),
            ("share", "succeeded", None),
            ("recreate", "failed", Some("storage")),
        ],
    );
    accounts.assert_private(&text);
    assert!(!text.contains(STORAGE_DETAIL));
    assert!(!text.contains(&replacement.to_string()));
    Ok(())
}

fn note(vault_id: VaultId) -> Item {
    Item {
        id: ItemId::new_random(),
        vault_id,
        title: PRIVATE.into(),
        tags: Vec::new(),
        favorite: false,
        notes: None,
        custom: Vec::new(),
        created: Timestamp(1),
        modified: Timestamp(1),
        deleted_at: None,
        attachments: rs_pass_model::Attachments::default(),
        kind: ItemKind::Note(Note {
            body: SecretText::from(PRIVATE.to_owned()),
        }),
    }
}

fn add_history_and_trash(vault: &mut Vault) -> Result<ItemId> {
    let mut item = note(vault.id());
    let id = item.id;
    vault.put(item.clone())?;
    item.title = format!("{PRIVATE}-edited");
    vault.put(item)?;
    vault.trash(id)?;
    Ok(id)
}
