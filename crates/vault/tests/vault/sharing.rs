//! Two accounts sharing a vault through a folder (`docs/tech/sharing.md`).

use std::path::{Path, PathBuf};

use rs_pass_crypto::{Kek, SecretKey};
use rs_pass_model::{Item, ItemId, ItemKind, Note, SecretText, Timestamp, VaultId};
use rs_pass_vault::{Error, Result, Role, Scope, Vault};
use secrecy::SecretString;

fn io(e: impl std::fmt::Display) -> Error {
    Error::KeyStore(e.to_string())
}

fn note(vault: VaultId, title: &str) -> Item {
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
        kind: ItemKind::Note(Note {
            body: SecretText::from(title.to_owned()),
        }),
    }
}

fn titles(v: &Vault) -> Result<Vec<String>> {
    let mut t: Vec<_> = v.list(Scope::All)?.into_iter().map(|i| i.title).collect();
    t.sort();
    Ok(t)
}

/// One person: data dir, personal vault, KEK.
struct Person {
    dir: PathBuf,
    personal: Vault,
    kek: Kek,
}

impl Person {
    fn new(root: &Path, name: &str) -> Result<Self> {
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).map_err(io)?;
        let password = SecretString::from("correct horse");
        let path = dir.join("vault.rspass");
        let (personal, kit) = Vault::create_for_tests(&path, &password)?;
        let kek = Vault::unlock_key(&path, &password, &kit.secret_key)?;
        let _: SecretKey = kit.secret_key;
        Ok(Self { dir, personal, kek })
    }

    fn join(&self, folder: &Path) -> Result<Vault> {
        let path = self.dir.join("shared.rspass");
        self.personal.join_shared(&self.kek, folder, &path)
    }
}

/// Alice's "Family" vault in a shared folder, Bob invited as `role` and joined.
fn family(root: &Path, role: Role) -> Result<(Person, Vault, Person, Vault, PathBuf)> {
    let alice = Person::new(root, "alice")?;
    let bob = Person::new(root, "bob")?;
    let folder = root.join("shared");
    std::fs::create_dir_all(&folder).map_err(io)?;
    let mut family = alice
        .personal
        .create_vault(&alice.kek, &alice.dir, "Family")?;
    family.put(note(family.id(), "wifi"))?;
    family.sync_attach(&folder)?;
    family.share(bob.personal.member_key(), role)?;
    family.sync_now()?;
    let bobs = bob.join(&folder)?;
    Ok((alice, family, bob, bobs, folder))
}

#[test]
fn members_read_and_write_each_others_items() -> Result<()> {
    let root = tempfile::tempdir().map_err(io)?;
    let (_alice, mut family, _bob, mut bobs, _) = family(root.path(), Role::Editor)?;
    assert_eq!(titles(&bobs)?, ["wifi"]);
    bobs.put(note(bobs.id(), "alarm code"))?;
    bobs.sync_now()?;
    let report = family.sync_now()?;
    assert!(report.errors.is_empty());
    assert_eq!(titles(&family)?, ["alarm code", "wifi"]);
    let members = family.members()?;
    assert_eq!(members.len(), 2);
    assert!(members.iter().any(|m| !m.me && m.role == Role::Editor));
    Ok(())
}

#[test]
fn checkpoint_uses_current_roster_and_only_owners_can_publish() -> Result<()> {
    let root = tempfile::tempdir().map_err(io)?;
    let (alice, mut owner, bob, mut editor, folder) = family(root.path(), Role::Editor)?;
    let mut item = note(editor.id(), "editor's item");
    let id = item.id;
    editor.put(item.clone())?;
    item.favorite = true;
    editor.put(item)?;
    editor.sync_now()?;
    assert!(matches!(editor.compact_sync(), Err(Error::NotOwner)));
    owner.compact_sync()?;

    let checkpoint =
        bob.personal
            .join_shared(&bob.kek, &folder, &bob.dir.join("checkpoint.rspass"))?;
    assert!(checkpoint.get(id)?.favorite);
    assert!(checkpoint.history(id)?.is_empty());

    owner.remove_member(bob.personal.member_key().user_id)?;
    owner.sync_now()?;
    let replay =
        alice
            .personal
            .join_shared(&alice.kek, &folder, &alice.dir.join("replay.rspass"))?;
    assert!(replay.get(id)?.favorite);
    assert_eq!(replay.history(id)?.len(), 1);
    Ok(())
}

#[test]
fn viewer_cannot_write() -> Result<()> {
    let root = tempfile::tempdir().map_err(io)?;
    let (_alice, _family, _bob, mut bobs, _) = family(root.path(), Role::Viewer)?;
    assert_eq!(titles(&bobs)?, ["wifi"]);
    assert!(matches!(
        bobs.put(note(bobs.id(), "x")),
        Err(Error::ReadOnly)
    ));
    assert!(matches!(
        bobs.share(bobs.member_key(), Role::Owner),
        Err(Error::NotOwner)
    ));
    Ok(())
}

#[test]
fn removed_member_cannot_read_new_items() -> Result<()> {
    let root = tempfile::tempdir().map_err(io)?;
    let (_alice, mut family, bob, mut bobs, folder) = family(root.path(), Role::Editor)?;
    bobs.put(note(bobs.id(), "before removal"))?;
    bobs.sync_now()?;
    family.sync_now()?;
    family.remove_member(bob.personal.member_key().user_id)?;
    family.put(note(family.id(), "after removal"))?;
    family.sync_now()?;
    assert_eq!(
        titles(&family)?,
        ["after removal", "before removal", "wifi"]
    );

    assert!(matches!(bobs.sync_now(), Err(Error::NotMember)));
    assert!(!titles(&bobs)?.contains(&"after removal".to_owned()));
    // A fresh join with Bob's account is refused too.
    let again = bob
        .personal
        .join_shared(&bob.kek, &folder, &bob.dir.join("again.rspass"));
    assert!(matches!(again, Err(Error::NotMember)));
    Ok(())
}

#[test]
fn unshared_account_cannot_join_and_stranger_cannot_share() -> Result<()> {
    let root = tempfile::tempdir().map_err(io)?;
    let (_alice, _family, _bob, mut bobs, folder) = family(root.path(), Role::Editor)?;
    let carol = Person::new(root.path(), "carol")?;
    assert!(matches!(carol.join(&folder), Err(Error::NotMember)));
    // An editor cannot invite.
    assert!(matches!(
        bobs.share(carol.personal.member_key(), Role::Editor),
        Err(Error::NotOwner)
    ));
    Ok(())
}

#[test]
fn second_owner_invites_and_both_converge() -> Result<()> {
    let root = tempfile::tempdir().map_err(io)?;
    let (_alice, mut family, _bob, mut bobs, folder) = family(root.path(), Role::Owner)?;
    let carol = Person::new(root.path(), "carol")?;
    bobs.share(carol.personal.member_key(), Role::Editor)?;
    bobs.sync_now()?;
    let mut carols = carol.join(&folder)?;
    assert_eq!(titles(&carols)?, ["wifi"]);
    carols.put(note(carols.id(), "from carol"))?;
    carols.sync_now()?;
    family.sync_now()?;
    bobs.sync_now()?;
    assert_eq!(titles(&family)?, ["from carol", "wifi"]);
    assert_eq!(titles(&bobs)?, ["from carol", "wifi"]);
    assert_eq!(family.members()?.len(), 3);
    Ok(())
}

#[test]
fn creator_rotates_after_a_member_leaves() -> Result<()> {
    let root = tempfile::tempdir().map_err(io)?;
    let (_alice, mut family, _bob, mut bobs, _) = family(root.path(), Role::Editor)?;
    assert!(family.created_by_me()?);
    assert!(!bobs.created_by_me()?);
    bobs.leave()?;
    bobs.sync_now().ok();
    family.sync_now()?;
    family.put(note(family.id(), "after leave"))?;
    family.sync_now()?;
    assert!(matches!(bobs.sync_now(), Err(Error::NotMember)));
    assert!(!titles(&bobs)?.contains(&"after leave".to_owned()));
    assert!(family.members()?.iter().any(|m| !m.me && m.removed));
    Ok(())
}

#[test]
fn item_moved_into_a_shared_vault_reaches_members_with_history() -> Result<()> {
    let root = tempfile::tempdir().map_err(io)?;
    let (mut alice, mut family, _bob, mut bobs, _) = family(root.path(), Role::Editor)?;
    let mut item = note(alice.personal.id(), "draft");
    let id = item.id;
    alice.personal.put(item.clone())?;
    item.title = "final".into();
    alice.personal.put(item)?;
    let moved = alice.personal.move_item(id, &mut family)?;
    family.sync_now()?;
    bobs.sync_now()?;
    assert_eq!(bobs.get(moved)?.title, "final");
    assert_eq!(bobs.history(moved)?.len(), 1);
    Ok(())
}

#[test]
fn nothing_after_the_leave_frame_is_accepted() -> Result<()> {
    use rs_pass_sync_client::FolderTransport;
    use rs_pass_sync_proto::{Payload, membership::Op};

    let root = tempfile::tempdir().map_err(io)?;
    let (_alice, mut family, _bob, mut bobs, folder) = family(root.path(), Role::Editor)?;
    let author = bobs
        .devices()?
        .into_iter()
        .find(|d| d.current)
        .ok_or(Error::Format)?
        .id;
    let transport = FolderTransport::open(&folder, bobs.id())?;
    let key = bobs.member_key();
    // The local edit was never published. Leaving must send only control frames.
    bobs.put(note(bobs.id(), "after leave"))?;
    bobs.leave()?;
    assert!(matches!(bobs.sync_now(), Ok(_) | Err(Error::NotMember)));
    let log = transport.read(author, key.public.signing(), None)?;
    assert!(log.frames.iter().any(|frame| matches!(&frame.payload,
        Payload::Membership(entry) if matches!(entry.op, Op::Remove { .. }))));
    assert!(!log.frames.iter().any(|frame| frame.record().is_some()));
    let report = family.sync_now()?;
    assert_eq!(report.refused_frames, 0);
    assert!(!titles(&family)?.contains(&"after leave".to_owned()));
    assert!(family.members()?.iter().any(|m| !m.me && m.removed));
    assert!(matches!(bobs.sync_now(), Err(Error::NotMember)));
    assert_eq!(
        transport.read(author, key.public.signing(), None)?.cursor,
        log.cursor
    );
    Ok(())
}

#[test]
fn login_found_only_in_a_read_only_vault_is_not_offered_for_saving() -> Result<()> {
    let root = tempfile::tempdir().map_err(io)?;
    let (_alice, mut family, bob, mut bobs, _) = family(root.path(), Role::Viewer)?;
    let shop = rs_pass_vault::new_login(
        "https://shop.test/login",
        "ann",
        "old",
        None,
        rs_pass_model::UrlRule::Domain,
    )
    .ok_or(Error::Format)?;
    family.put(shop)?;
    family.sync_now()?;
    bobs.sync_now()?;
    let vaults = [bob.personal, bobs];
    let check =
        |password| rs_pass_vault::check_login(&vaults, "https://shop.test", "ann", password);
    // Bob cannot update Alice's login, and a copy in his own vault would be a duplicate.
    assert_eq!(check("new")?, rs_pass_vault::LoginMatch::Stored);
    assert_eq!(
        rs_pass_vault::check_login(&vaults, "https://shop.test", "bob", "pw")?,
        rs_pass_vault::LoginMatch::New
    );
    Ok(())
}

#[test]
fn viewer_import_preserves_index_and_records_after_reopen() -> Result<()> {
    for initial in [Role::Viewer, Role::Editor] {
        let root = tempfile::tempdir().map_err(io)?;
        let (_, mut owner, bob, mut shared, _) = family(root.path(), initial)?;
        if initial == Role::Editor {
            assert_eq!(shared.import(vec![note(shared.id(), "allowed")])?.added, 1);
            let (report, skipped) = shared.import_new(vec![note(shared.id(), "also allowed")])?;
            assert_eq!((report.added, skipped), (1, 0));
            assert_eq!(shared.sync_now()?.pushed, 2);
            owner.sync_now()?;
            owner.set_member_role(bob.personal.member_key().user_id, Role::Viewer)?;
            owner.sync_now()?;
            shared.sync_now()?;
        }
        let before = titles(&shared)?;
        let items = vec![note(shared.id(), "blocked")];
        assert_eq!(shared.import_preview(&items)?.total, 1);
        assert!(matches!(shared.import(items.clone()), Err(Error::ReadOnly)));
        assert!(matches!(shared.import_new(items), Err(Error::ReadOnly)));
        assert_eq!(titles(&shared)?, before);
        drop(shared);
        let mut reopened = Vault::unlock_with_key(&bob.dir.join("shared.rspass"), &bob.kek)?;
        assert_eq!(titles(&reopened)?, before);
        assert_eq!(reopened.sync_now()?.pushed, 0);
    }
    Ok(())
}
