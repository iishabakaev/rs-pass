use rs_pass_vault::Role;

use super::*;

#[test]
fn leave_bound_is_the_actual_last_control_frame_even_with_an_offline_edit() -> Result<()> {
    use rs_pass_sync_client::FolderTransport;
    use rs_pass_sync_proto::{Payload, membership::Op};

    for role in [Role::Viewer, Role::Editor] {
        let dir = tempfile::tempdir().map_err(io)?;
        let folder = dir.path().join("folder");
        let pass = SecretString::from("fixture");
        let (mut owner, _) = Vault::create_for_tests(&dir.path().join("owner"), &pass)?;
        let (peer, _) = Vault::create_for_tests(&dir.path().join("peer"), &pass)?;
        let key = peer.member_key();
        owner.sync_attach(&folder)?;
        owner.share(key.clone(), role)?;
        sync(&mut owner)?;
        let mut member = peer.join_shared(peer.kek(), &folder, &dir.path().join("shared"))?;
        sync(&mut owner)?;
        let local = login(owner.id(), "draft", "local");
        let draft_id = local.id;
        if role == Role::Editor {
            member.put(local)?;
        }
        let author = current(&member)?;
        verify_leave(&mut member, &mut owner, draft_id)?;
        let log =
            FolderTransport::open(&folder, owner.id())?.read(author, key.public.signing(), None)?;
        assert_eq!(log.cursor.seq, 2);
        assert!(matches!(&log.frames.last().ok_or(Error::Format)?.payload,
            Payload::Membership(entry) if matches!(&entry.op,
                Op::Remove { bounds, .. } if bounds.len() == 1
                    && bounds[0].device_id == author && bounds[0].accepted_until == log.cursor.seq)));
    }
    Ok(())
}

#[test]
fn failed_author_switch_keeps_drafts_private_and_rejects_stale_rounds() -> Result<()> {
    let (setup, mut owner, _) = Setup::two_devices()?;
    let (peer, _) = Vault::create_for_tests(&setup.path("peer"), &setup.password)?;
    let key = peer.member_key();
    owner.share(key.clone(), Role::Editor)?;
    sync(&mut owner)?;
    let path = setup.path("shared");
    let mut member = peer.join_shared_server(peer.kek(), &setup.server.url, owner.id(), &path)?;
    let original = current(&member)?;
    sync(&mut owner)?;
    let draft = login(owner.id(), "draft", "local");
    let id = draft.id;
    member.put(draft)?;
    owner.set_member_role(key.user_id, Role::Viewer)?;
    sync(&mut owner)?;
    sync(&mut member)?;
    let mut other = Vault::unlock_with_key(&path, peer.kek())?;
    let fetched = member
        .sync_prepare(member.sync_target()?.fetch_join()?.as_ref())?
        .exchange()?;
    owner.set_member_role(key.user_id, Role::Editor)?;
    sync(&mut owner)?;
    let db = rusqlite::Connection::open(&path)?;
    db.execute_batch(
        "CREATE TRIGGER reject_device BEFORE INSERT ON devices
         BEGIN SELECT RAISE(ABORT, 'device'); END;",
    )?;
    assert!(member.sync_now().is_err());
    assert_eq!(current(&member)?, original);
    assert!(member.check_writable().is_err());
    db.execute_batch("DROP TRIGGER reject_device")?;
    sync(&mut member)?;
    assert_ne!(current(&member)?, original);
    assert!(matches!(
        member.sync_finish(fetched),
        Err(Error::NotAttached)
    ));
    assert!(matches!(other.sync_now(), Err(Error::KeyEpochConflict)));
    assert!(matches!(
        other.put(login(owner.id(), "stale", "old")),
        Err(Error::KeyEpochConflict)
    ));
    assert_eq!(member.get(id)?.title, "draft");
    assert_eq!(sync(&mut owner)?, 0);
    assert!(matches!(owner.get(id), Err(Error::NotFound(_))));
    Ok(())
}

#[derive(Clone, Copy)]
enum Route {
    Server,
    Folder,
    Both,
}

fn sync(vault: &mut Vault) -> Result<usize> {
    let report = vault.sync_now()?;
    assert!(report.transport_errors.is_empty(), "{report:?}");
    assert!(report.errors.is_empty(), "{report:?}");
    assert_eq!(report.refused_frames, 0);
    Ok(report.pulled)
}

fn role_change(route: Route, draft: bool, leave: bool) -> Result<()> {
    let dir = tempfile::tempdir().map_err(io)?;
    let folder = dir.path().join("folder");
    let path = dir.path().join("member");
    let password = SecretString::from("fixture");
    let (mut owner, _) = Vault::create_for_tests(&dir.path().join("owner"), &password)?;
    let (peer, _) = Vault::create_for_tests(&dir.path().join("peer"), &password)?;
    let key = peer.member_key();
    owner.share(key.clone(), Role::Editor)?;
    let server = if matches!(route, Route::Server | Route::Both) {
        let server = TestServer::start(&dir.path().join("relay.sqlite"))?;
        owner.sync_attach_server(&server.url, None)?;
        Some(server)
    } else {
        None
    };
    if matches!(route, Route::Folder | Route::Both) {
        owner.sync_attach(&folder)?;
    }
    sync(&mut owner)?;
    let mut member = if let Some(server) = &server {
        peer.join_shared_server(peer.kek(), &server.url, owner.id(), &path)?
    } else {
        peer.join_shared(peer.kek(), &folder, &path)?
    };
    if matches!(route, Route::Both) {
        member.sync_attach(&folder)?;
    }
    let old = current(&member)?;
    let original = login(owner.id(), "before demotion", "published");
    let original_id = original.id;
    member.put(original)?;
    sync(&mut member)?;
    assert_eq!(sync(&mut owner)?, 1);
    assert!(owner.devices()?.iter().any(|d| d.id == old));

    let local = login(owner.id(), "offline", "draft");
    let draft_id = local.id;
    if draft {
        member.put(local)?;
    }
    owner.set_member_role(key.user_id, Role::Viewer)?;
    sync(&mut owner)?;
    sync(&mut member)?;
    assert!(matches!(member.check_writable(), Err(Error::ReadOnly)));
    if leave {
        return verify_leave(&mut member, &mut owner, draft_id);
    }

    owner.set_member_role(key.user_id, Role::Editor)?;
    sync(&mut owner)?;
    sync(&mut member)?;
    drop(member);
    let mut member = Vault::unlock_with_key(&path, peer.kek())?;
    let fresh = login(owner.id(), "after promotion", "published");
    let fresh_id = fresh.id;
    member.put(fresh)?;
    sync(&mut member)?;
    assert_eq!(sync(&mut owner)?, 1);
    assert_eq!(owner.get(fresh_id)?.title, "after promotion");
    assert_eq!(owner.get(original_id)?.title, "before demotion");
    assert!(matches!(owner.get(draft_id), Err(Error::NotFound(_))));
    assert_ne!(current(&member)?, old);
    if draft {
        assert_eq!(member.get(draft_id)?.title, "offline");
    }
    let reply = login(owner.id(), "reply", "published");
    let reply_id = reply.id;
    owner.put(reply)?;
    sync(&mut owner)?;
    assert_eq!(sync(&mut member)?, 1);
    assert_eq!(member.get(reply_id)?.title, "reply");
    assert_eq!(sync(&mut owner)?, 0);
    assert!(owner.history(fresh_id)?.is_empty());
    Ok(())
}

pub(super) fn verify_leave(member: &mut Vault, owner: &mut Vault, draft: ItemId) -> Result<()> {
    member.leave()?;
    for _ in 0..2 {
        assert!(matches!(member.sync_now(), Err(Error::NotMember)));
    }
    assert_eq!(sync(owner)?, 0);
    assert!(owner.members()?.iter().any(|m| !m.me && m.removed));
    assert!(matches!(owner.get(draft), Err(Error::NotFound(_))));
    assert_eq!(sync(owner)?, 0);
    Ok(())
}

#[test]
fn promoted_editor_server() -> Result<()> {
    for draft in [false, true] {
        role_change(Route::Server, draft, false)?;
    }
    Ok(())
}

#[test]
fn promoted_editor_folder() -> Result<()> {
    for draft in [false, true] {
        role_change(Route::Folder, draft, false)?;
    }
    Ok(())
}

#[test]
fn promoted_editor_both() -> Result<()> {
    for draft in [false, true] {
        role_change(Route::Both, draft, false)?;
    }
    Ok(())
}

#[test]
fn demoted_editor_leaves_without_publishing_drafts() -> Result<()> {
    for route in [Route::Server, Route::Folder, Route::Both] {
        for draft in [false, true] {
            role_change(route, draft, true)?;
        }
    }
    Ok(())
}

#[test]
fn a_later_remote_edit_does_not_publish_a_private_field_through_an_automatic_merge() -> Result<()> {
    let (setup, mut owner, _) = Setup::two_devices()?;
    let (peer, _) = Vault::create_for_tests(&setup.path("peer"), &setup.password)?;
    let member = peer.member_key();
    owner.share(member.clone(), Role::Editor)?;
    let base = login(owner.id(), "base", "synthetic");
    let id = base.id;
    owner.put(base)?;
    sync(&mut owner)?;
    let path = setup.path("shared");
    let mut editor = peer.join_shared_server(peer.kek(), &setup.server.url, owner.id(), &path)?;
    sync(&mut owner)?;
    let mut offline = editor.get(id)?;
    offline.notes = Some(SecretText::from("private".to_owned()));
    editor.put(offline)?;
    owner.set_member_role(member.user_id, Role::Viewer)?;
    sync(&mut owner)?;
    sync(&mut editor)?;
    owner.set_member_role(member.user_id, Role::Editor)?;
    sync(&mut owner)?;
    sync(&mut editor)?;
    let mut latest = owner.get(id)?;
    latest.title = "remote edit".into();
    owner.put(latest)?;
    sync(&mut owner)?;
    let db = rusqlite::Connection::open(&path)?;
    db.execute_batch(
        "CREATE TRIGGER reject_draft BEFORE INSERT ON meta WHEN NEW.key GLOB 'sync.draft.*'
         BEGIN SELECT RAISE(ABORT, 'draft marker'); END;",
    )?;
    assert_eq!(editor.sync_now()?.errors.len(), 1);
    assert_eq!(editor.get(id)?.title, "base");
    db.execute_batch("DROP TRIGGER reject_draft")?;
    assert_eq!(sync(&mut editor)?, 1);
    drop(editor);
    let mut editor = Vault::unlock_with_key(&path, peer.kek())?;
    assert_eq!(editor.get(id)?.title, "remote edit");
    assert_eq!(
        editor.get(id)?.notes.as_ref().map(SecretText::expose),
        Some("private")
    );
    for _ in 0..2 {
        assert_eq!(editor.sync_now()?.pushed, 0);
    }
    let fresh = login(owner.id(), "new", "synthetic");
    let fresh_id = fresh.id;
    editor.put(fresh)?;
    sync(&mut editor)?;
    sync(&mut owner)?;
    assert_eq!(owner.get(fresh_id)?.title, "new");
    assert!(owner.get(id)?.notes.is_none());
    let mut explicit = editor.get(id)?;
    explicit.notes = Some(SecretText::from("approved".to_owned()));
    editor.put(explicit)?;
    assert_eq!(editor.sync_now()?.pushed, 1);
    assert_eq!(sync(&mut owner)?, 1);
    assert_eq!(
        owner.get(id)?.notes.as_ref().map(SecretText::expose),
        Some("approved")
    );
    Ok(())
}
