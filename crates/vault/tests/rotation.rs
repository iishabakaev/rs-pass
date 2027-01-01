//! A failed rotation must not change who can read subsequent writes.

use rs_pass_model::{Item, ItemId, ItemKind, Note, SecretText, Timestamp, VaultId};
use rs_pass_vault::{Error, Result, Role, Vault};
use rusqlite::Connection;
use secrecy::SecretString;

fn note(vault_id: VaultId, title: &str) -> Item {
    Item {
        id: ItemId::new_random(),
        vault_id,
        title: title.into(),
        tags: Vec::new(),
        favorite: false,
        notes: None,
        custom: Vec::new(),
        created: Timestamp(1),
        modified: Timestamp(1),
        deleted_at: None,
        attachments: rs_pass_model::Attachments::default(),
        kind: ItemKind::Note(Note {
            body: SecretText::from(title.to_owned()),
        }),
    }
}

fn epoch(db: &Connection) -> Result<u32> {
    Ok(
        db.query_row("SELECT value FROM meta WHERE key='key_epoch'", [], |r| {
            r.get(0)
        })?,
    )
}

fn fail_header(db: &Connection) -> Result<()> {
    Ok(db.execute_batch(
        "CREATE TRIGGER reject BEFORE UPDATE ON meta WHEN NEW.key = 'key_epoch'
         BEGIN SELECT RAISE(ABORT, 'header'); END;",
    )?)
}

fn fail_event(db: &Connection) -> Result<()> {
    let before = epoch(db)?;
    Ok(db.execute_batch(&format!(
        "CREATE TRIGGER reject BEFORE INSERT ON membership
         WHEN (SELECT value FROM meta WHERE key='key_epoch') > {before}
         BEGIN SELECT RAISE(ABORT, 'rotation'); END;"
    ))?)
}

fn interrupted(fail: fn(&Connection) -> Result<()>, revoke: bool) -> Result<()> {
    let dir = tempfile::tempdir().map_err(|e| Error::KeyStore(e.to_string()))?;
    let path = dir.path().join("owner");
    let folder = dir.path().join("folder");
    let pass = SecretString::from("fixture");
    let (mut owner, kit) = Vault::create_for_tests(&path, &pass)?;
    let (peer, _) = Vault::create_for_tests(&dir.path().join("peer"), &pass)?;
    let (other, _) = Vault::create_for_tests(&dir.path().join("other"), &pass)?;
    owner.sync_attach(&folder)?;
    owner.share(peer.member_key(), Role::Editor)?;
    owner.share(other.member_key(), Role::Viewer)?;
    owner.sync_now()?;
    let mut remaining = peer.join_shared(peer.kek(), &folder, &dir.path().join("remaining"))?;
    let target = other.join_shared(other.kek(), &folder, &dir.path().join("target"))?;
    let device = target
        .devices()?
        .into_iter()
        .find(|d| d.current)
        .ok_or(Error::Format)?
        .id;
    owner.sync_now()?;
    let change = |v: &mut Vault| {
        if revoke {
            v.revoke_after_join(device, None)
        } else {
            v.remove_member(other.member_key().user_id)
        }
    };
    let db = Connection::open(&path)?;
    let before = epoch(&db)?;
    let members = owner.members()?;
    fail(&db)?;
    assert!(change(&mut owner).is_err());
    db.execute_batch("DROP TRIGGER reject")?;
    let first = note(owner.id(), "after failure");
    let first_id = first.id;
    owner.put(first)?;
    drop(owner);
    let mut owner = Vault::unlock(&path, &pass, &kit.secret_key)?;
    assert_eq!(owner.get(first_id)?.title, "after failure");
    assert_eq!(epoch(&db)?, before);
    assert_eq!(owner.members()?, members);
    assert!(!owner.devices()?.iter().any(|d| d.revoked));
    change(&mut owner)?;
    assert_eq!(epoch(&db)?, before + 1);
    let next = note(owner.id(), "after retry");
    let next_id = next.id;
    owner.put(next)?;
    owner.sync_now()?;
    let report = remaining.sync_now()?;
    assert!(report.errors.is_empty(), "{report:?}");
    assert_eq!(remaining.get(first_id)?.title, "after failure");
    assert_eq!(remaining.get(next_id)?.title, "after retry");
    assert_eq!(remaining.members()?.iter().any(|m| m.removed), !revoke);
    assert_eq!(remaining.devices()?.iter().any(|d| d.revoked), revoke);
    Ok(())
}

#[test]
fn failed_removal_header_keeps_the_committed_epoch() -> Result<()> {
    interrupted(fail_header, false)
}

#[test]
fn failed_removal_event_rolls_back_header_and_member() -> Result<()> {
    interrupted(fail_event, false)
}

#[test]
fn failed_device_rotation_keeps_the_device_and_epoch() -> Result<()> {
    interrupted(fail_header, true)?;
    interrupted(fail_event, true)
}

#[test]
fn failed_first_invitation_rolls_back_the_genesis_and_can_be_retried() -> Result<()> {
    let dir = tempfile::tempdir().map_err(|e| Error::KeyStore(e.to_string()))?;
    let path = dir.path().join("owner");
    let pass = SecretString::from("fixture");
    let (mut owner, kit) = Vault::create_for_tests(&path, &pass)?;
    let (peer, _) = Vault::create_for_tests(&dir.path().join("peer"), &pass)?;
    let db = Connection::open(&path)?;
    fail_event(&db)?;
    assert!(owner.share(peer.member_key(), Role::Editor).is_err());
    db.execute_batch("DROP TRIGGER reject")?;
    assert!(!owner.created_by_me()?);
    assert_eq!(owner.members()?.len(), 1);
    let item = note(owner.id(), "after failed invite");
    let id = item.id;
    owner.put(item)?;
    drop(owner);
    let mut owner = Vault::unlock(&path, &pass, &kit.secret_key)?;
    assert_eq!(owner.get(id)?.title, "after failed invite");
    owner.share(peer.member_key(), Role::Editor)?;
    let folder = dir.path().join("folder");
    owner.sync_attach(&folder)?;
    owner.sync_now()?;
    let joined = peer.join_shared(peer.kek(), &folder, &dir.path().join("joined"))?;
    assert_eq!(joined.get(id)?.title, "after failed invite");
    assert_eq!(joined.members()?.len(), 2);
    Ok(())
}

#[test]
fn failed_epoch_adoption_blocks_writes_until_the_current_epoch_is_saved() -> Result<()> {
    let dir = tempfile::tempdir().map_err(|e| Error::KeyStore(e.to_string()))?;
    let path = dir.path().join("member");
    let folder = dir.path().join("folder");
    let pass = SecretString::from("fixture");
    let (mut owner, _) = Vault::create_for_tests(&dir.path().join("owner"), &pass)?;
    let (peer, _) = Vault::create_for_tests(&dir.path().join("peer"), &pass)?;
    let (other, _) = Vault::create_for_tests(&dir.path().join("other"), &pass)?;
    owner.share(peer.member_key(), Role::Owner)?;
    owner.share(other.member_key(), Role::Viewer)?;
    owner.sync_attach(&folder)?;
    owner.sync_now()?;
    let mut remaining = peer.join_shared(peer.kek(), &folder, &path)?;
    owner.remove_member(other.member_key().user_id)?;
    owner.sync_now()?;
    let db = Connection::open(&path)?;
    fail_header(&db)?;
    assert!(remaining.sync_now().is_err());
    db.execute_batch("DROP TRIGGER reject")?;
    assert!(matches!(
        remaining.put(note(owner.id(), "blocked")),
        Err(Error::KeyEpochConflict)
    ));
    assert!(matches!(
        remaining.share(other.member_key(), Role::Viewer),
        Err(Error::KeyEpochConflict)
    ));
    remaining.sync_now()?;
    let item = note(owner.id(), "saved");
    let id = item.id;
    remaining.put(item)?;
    remaining.sync_now()?;
    drop(remaining);
    assert_eq!(
        Vault::unlock_with_key(&path, peer.kek())?.get(id)?.title,
        "saved"
    );
    owner.sync_now()?;
    assert_eq!(owner.get(id)?.title, "saved");
    Ok(())
}
