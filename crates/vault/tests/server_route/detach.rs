use super::*;
use rs_pass_vault::Scope;

fn sync(vault: &mut Vault) -> Result<()> {
    let report = vault.sync_now()?;
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    assert!(report.transport_errors.is_empty());
    Ok(())
}

#[test]
fn purge_moves_without_its_author_in_either_order() -> Result<()> {
    for stale_first in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let path = |name| dir.path().join(name);
        let old = Relay::start(&path("old.db"));
        let new = Relay::start(&path("new.db"));
        let pass = SecretString::from("fixture");
        let (mut a, kit) = Vault::create_for_tests(&path("a"), &pass)?;
        let item = new_login(
            "https://example.test",
            "login",
            "sample",
            None,
            UrlRule::Domain,
        )
        .unwrap();
        let id = item.id;
        a.put(item)?;
        a.sync_attach_server(&old.url, None)?;
        sync(&mut a)?;
        let mut b = Vault::join_server(&old.url, a.id(), &path("b"), &pass, &kit.secret_key)?;
        let mut c = Vault::join_server(&old.url, a.id(), &path("c"), &pass, &kit.secret_key)?;
        b.trash(id)?;
        b.purge(id)?;
        sync(&mut b)?;
        drop(b);
        sync(&mut a)?;
        assert_eq!(a.list(Scope::All)?, [] as [rs_pass_model::IndexTier; 0]);
        assert_eq!(c.list(Scope::All)?.len(), 1);
        old.stop();
        a.sync_detach_method(SyncMethod::Server)?;
        c.sync_detach()?;
        let (first, second) = if stale_first {
            (&mut c, &mut a)
        } else {
            (&mut a, &mut c)
        };
        first.sync_attach_server(&new.url, None)?;
        sync(first)?;
        second.sync_attach_server(&new.url, None)?;
        sync(second)?;
        let mut fresh =
            Vault::join_server(&new.url, a.id(), &path("fresh"), &pass, &kit.secret_key)?;
        for _ in 0..2 {
            for device in [&mut a, &mut c, &mut fresh] {
                sync(device)?;
                assert_eq!(
                    device.list(Scope::All)?,
                    [] as [rs_pass_model::IndexTier; 0]
                );
                assert!(matches!(device.get(id), Err(Error::NotFound(_))));
                assert!(matches!(device.history(id), Err(Error::NotFound(_))));
            }
        }
        new.stop();
    }
    Ok(())
}

#[test]
fn invited_members_move_with_the_creator_and_keep_their_roles() -> Result<()> {
    let dir = tempfile::tempdir().unwrap();
    let path = |name| dir.path().join(name);
    let old = Relay::start(&path("old.db"));
    let new = Relay::start(&path("new.db"));
    let pass = SecretString::from("fixture");
    let (mut owner, _) = Vault::create_for_tests(&path("a"), &pass)?;
    let (editor, _) = Vault::create_for_tests(&path("b"), &pass)?;
    let (viewer, _) = Vault::create_for_tests(&path("c"), &pass)?;
    owner.share(editor.member_key(), Role::Editor)?;
    owner.share(viewer.member_key(), Role::Viewer)?;
    let mut item = new_login(
        "https://example.test",
        "login",
        "sample",
        Some("initial"),
        UrlRule::Domain,
    )
    .unwrap();
    let id = item.id;
    owner.put(item.clone())?;
    item.title = "before move".into();
    owner.put(item)?;
    owner.sync_attach_server(&old.url, None)?;
    sync(&mut owner)?;
    let join = |account: &Vault, name| {
        account.join_shared_server(account.kek(), &old.url, owner.id(), &path(name))
    };
    let mut b = join(&editor, "editor")?;
    let mut c = join(&viewer, "viewer")?;
    old.stop();
    for device in [&mut owner, &mut b, &mut c] {
        device.sync_detach()?;
    }
    assert!(matches!(
        b.sync_attach_server(&new.url, None),
        Err(Error::FolderMismatch)
    ));
    assert!(b.sync_server()?.is_none());
    // Another shared vault from the same account has the same creator key but
    // a different membership log. A misdirected join must not replace the pin.
    let mut other = owner.create_vault(owner.kek(), dir.path(), "other")?;
    other.share(editor.member_key(), Role::Editor)?;
    let folder = path("wrong");
    other.sync_attach(&folder)?;
    sync(&mut other)?;
    std::fs::rename(
        folder.join(other.id().to_string()),
        folder.join(owner.id().to_string()),
    )
    .unwrap();
    assert!(matches!(b.sync_attach(&folder), Err(Error::FolderMismatch)));
    assert!(b.sync_folder()?.is_none());
    owner.sync_attach_server(&new.url, None)?;
    sync(&mut owner)?;
    let mut b = Vault::unlock_with_key(&path("editor"), editor.kek())?;
    let mut c = Vault::unlock_with_key(&path("viewer"), viewer.kek())?;
    for (device, role) in [(&mut b, Role::Editor), (&mut c, Role::Viewer)] {
        device.sync_attach_server(&new.url, None)?;
        sync(device)?;
        assert!(
            device
                .members()?
                .iter()
                .any(|m| m.me && m.role == role && !m.removed)
        );
        assert_eq!(device.members()?.len(), 3);
        assert!(
            device
                .history(id)?
                .iter()
                .any(|rev| rev.item.title == "initial")
        );
    }
    let mut edit = b.get(id)?;
    edit.title = "after move".to_owned();
    b.put(edit)?;
    sync(&mut b)?;
    for device in [&mut owner, &mut c] {
        sync(device)?;
        assert_eq!(device.get(id)?.title, "after move");
    }
    assert!(matches!(c.put(c.get(id)?), Err(Error::ReadOnly)));
    new.stop();
    Ok(())
}
