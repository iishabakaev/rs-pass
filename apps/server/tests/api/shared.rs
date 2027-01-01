//! Shared vaults: login, push and join replace checked against the folded membership
//! (`docs/tech/sharing.md` § Server ACL).

use reqwest::StatusCode;
use rs_pass_crypto::{Purpose, SigningKey, UserKeyset};
use rs_pass_model::{DeviceId, Timestamp};
use rs_pass_sync_proto::membership::{
    Bound, Entry, MemberKey, Membership, Op, Role, succession_message,
};
use rs_pass_sync_proto::server::ErrorCode;
use rs_pass_sync_proto::{Cursor, JoinInfo, Payload};

use crate::support::{Device, Server, TestResult, Vault, code};

/// Member other than the creator (creator id is `[3; 16]`).
pub struct User {
    pub id: [u8; 16],
    keys: UserKeyset,
}

impl User {
    pub fn new(tag: u8) -> TestResult<Self> {
        Ok(Self {
            id: [tag; 16],
            keys: UserKeyset::generate()?,
        })
    }

    fn key(&self) -> TestResult<MemberKey> {
        Ok(MemberKey {
            user_id: self.id,
            public: self.keys.public_key()?,
        })
    }
}

/// Vault whose join file carries a membership log rooted at the creator's genesis.
pub struct Shared {
    pub vault: Vault,
    set: Membership,
}

impl Shared {
    fn new(vault: Vault) -> TestResult<Self> {
        let creator = MemberKey {
            user_id: vault.join.user_id,
            public: vault.join.user_public.clone(),
        };
        let mut shared = Self {
            vault,
            set: Membership::default(),
        };
        let genesis = shared.entry_by_creator(Op::Genesis(creator))?;
        shared.set.insert(genesis)?;
        shared.vault.join = shared.creator_join()?;
        Ok(shared)
    }

    fn entry(&self, key: &SigningKey, signer: [u8; 16], op: Op) -> TestResult<Entry> {
        let parents = self.set.heads();
        Ok(Entry::sign(
            key,
            self.vault.id,
            parents,
            signer,
            op,
            Timestamp(2),
        )?)
    }

    fn entry_by_creator(&self, op: Op) -> TestResult<Entry> {
        self.entry(self.vault.user.signing_key(), self.vault.join.user_id, op)
    }

    fn by_creator(&mut self, op: Op) -> TestResult {
        let entry = self.entry_by_creator(op)?;
        self.set.insert(entry)?;
        Ok(())
    }

    fn by(&mut self, user: &User, op: Op) -> TestResult {
        let entry = self.entry(user.keys.signing_key(), user.id, op)?;
        self.set.insert(entry)?;
        Ok(())
    }

    /// Join file with the current entry set, signed by `key`, naming `signer`.
    fn join_by(&self, key: &SigningKey, signer: Option<[u8; 16]>) -> TestResult<JoinInfo> {
        let mut join = self.vault.join.clone();
        join.entries = self.set.entries().cloned().collect();
        join.signer = signer;
        join.sign(key)?;
        Ok(join)
    }

    pub fn creator_join(&self) -> TestResult<JoinInfo> {
        self.join_by(self.vault.user.signing_key(), None)
    }

    pub fn device(&self, user: &User) -> TestResult<Device> {
        Device::certified_by(
            self.vault.id,
            user.keys.signing_key(),
            Some(user.id),
            DeviceId::new_random(),
        )
    }

    pub fn put(&self, server: &Server, join: &JoinInfo) -> TestResult<StatusCode> {
        Ok(server.put_join(self.vault.id, join, None)?.status())
    }
}

/// Shared vault on `server` with an editor (tag 1) and a viewer (tag 2).
pub fn setup(server: &Server) -> TestResult<(Shared, User, User)> {
    let (editor, viewer) = (User::new(1)?, User::new(2)?);
    let mut shared = Shared::new(Vault::new()?)?;
    shared.by_creator(Op::Add(editor.key()?, Role::Editor))?;
    shared.by_creator(Op::Add(viewer.key()?, Role::Viewer))?;
    assert_eq!(
        shared.put(server, &shared.creator_join()?)?,
        StatusCode::CREATED
    );
    Ok((shared, editor, viewer))
}

/// Push the next `frames` of `device` from its cursor before they were made.
fn push(
    server: &Server,
    token: &str,
    shared: &Shared,
    device: &Device,
    at: Cursor,
    frames: &[Vec<u8>],
) -> TestResult<reqwest::blocking::Response> {
    server.push(token, shared.vault.id, device.id, at, frames)
}

fn login_status(
    server: &Server,
    shared: &Shared,
    device: &Device,
) -> TestResult<(StatusCode, ErrorCode)> {
    let challenge = server.challenge(shared.vault.id, device.id)?;
    let response = server.session(
        shared.vault.id,
        &device.answer(shared.vault.id, &challenge, true),
    )?;
    let (status, code, _) = code(response)?;
    Ok((status, code))
}

#[test]
fn mirroring_uses_the_current_writer_role_of_sender_and_original_author() -> TestResult {
    let server = Server::memory()?;
    let (shared, editor, viewer) = setup(&server)?;
    let mut writer = shared.device(&editor)?;
    let mut reader = shared.device(&viewer)?;
    let read_session = server.login(&shared.vault, &reader)?;
    let courier = shared.device(&editor)?;
    let write_session = server.login(&shared.vault, &courier)?;
    let records = writer.frames(2)?;
    let id = shared.vault.id;
    assert_eq!(
        code(server.mirror(&read_session, id, &writer, Cursor::START, &records)?)?.1,
        ErrorCode::Forbidden
    );
    let read_only = reader.frames(2)?;
    assert_eq!(
        code(server.mirror(&write_session, id, &reader, Cursor::START, &read_only)?)?.1,
        ErrorCode::Forbidden
    );
    assert_eq!(
        server
            .mirror(&write_session, id, &writer, Cursor::START, &records)?
            .status(),
        StatusCode::OK
    );
    Ok(())
}

#[test]
fn active_writer_forwards_only_the_accepted_history_of_a_removed_editor() -> TestResult {
    let server = Server::memory()?;
    let (mut shared, editor, _) = setup(&server)?;
    let mut author = shared.device(&editor)?;
    let origin = author.frames(2)?;
    let at = author.cursor;
    let later = author.frames(1)?;
    shared.by_creator(Op::Remove {
        user_id: editor.id,
        bounds: vec![Bound {
            device_id: author.id,
            accepted_until: at.seq,
        }],
    })?;
    assert_eq!(
        shared.put(&server, &shared.creator_join()?)?,
        StatusCode::OK
    );
    let courier = shared.vault.device()?;
    let token = server.login(&shared.vault, &courier)?;
    assert_eq!(
        server
            .mirror(&token, shared.vault.id, &author, Cursor::START, &origin)?
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        code(server.mirror(&token, shared.vault.id, &author, at, &later)?)?.1,
        ErrorCode::Forbidden
    );
    Ok(())
}

#[test]
fn member_and_creator_devices_log_in_and_push() -> TestResult {
    let server = Server::memory()?;
    let (shared, editor, _) = setup(&server)?;
    let mut member = shared.device(&editor)?;
    let token = server.login(&shared.vault, &member)?;
    let frames = member.frames(3)?;
    let pushed = push(&server, &token, &shared, &member, Cursor::START, &frames)?;
    assert_eq!(pushed.status(), StatusCode::OK);
    let mut own = shared.vault.device()?;
    let token = server.login(&shared.vault, &own)?;
    let frames = own.frames(2)?;
    let pushed = push(&server, &token, &shared, &own, Cursor::START, &frames)?;
    assert_eq!(pushed.status(), StatusCode::OK);
    Ok(())
}

#[test]
fn viewer_pushes_its_log_but_no_records() -> TestResult {
    let server = Server::memory()?;
    let (shared, _, viewer) = setup(&server)?;
    let mut device = shared.device(&viewer)?;
    let token = server.login(&shared.vault, &device)?;
    assert_eq!(
        crate::usage::usage(&server, &shared.vault, &token)?.device_count,
        1
    );
    let mut frames = device.frames(1)?;
    let entry = shared.entry_by_creator(Op::Remove {
        user_id: viewer.id,
        bounds: Vec::new(),
    })?;
    frames.push(device.frame(Payload::Membership(Box::new(entry)))?);
    let pushed = push(&server, &token, &shared, &device, Cursor::START, &frames)?;
    assert_eq!(pushed.status(), StatusCode::OK);
    let at = device.cursor;
    let record = device.frames(1)?;
    let refused = push(&server, &token, &shared, &device, at, &record)?;
    assert_eq!(code(refused)?.0, StatusCode::FORBIDDEN);
    Ok(())
}

#[test]
fn removed_member_cannot_log_in_or_push() -> TestResult {
    let server = Server::memory()?;
    let (mut shared, editor, _) = setup(&server)?;
    let mut device = shared.device(&editor)?;
    let token = server.login(&shared.vault, &device)?;
    crate::usage::usage(&server, &shared.vault, &token)?;
    let frames = device.frames(1)?;
    assert_eq!(
        push(&server, &token, &shared, &device, Cursor::START, &frames)?.status(),
        StatusCode::OK
    );
    shared.by_creator(Op::Remove {
        user_id: editor.id,
        bounds: vec![Bound {
            device_id: device.id,
            accepted_until: 1,
        }],
    })?;
    assert_eq!(
        shared.put(&server, &shared.creator_join()?)?,
        StatusCode::OK
    );
    let refused = (StatusCode::FORBIDDEN, ErrorCode::Forbidden);
    let url = server.vault_url(shared.vault.id, "usage");
    assert_eq!(
        code(Server::authed(server.http.get(url), &token)?)?.1,
        ErrorCode::Forbidden
    );
    assert_eq!(login_status(&server, &shared, &device)?, refused);
    assert_eq!(
        login_status(&server, &shared, &shared.device(&editor)?)?,
        refused
    );
    // The session opened before the removal no longer pushes.
    let at = device.cursor;
    let record = device.frames(1)?;
    let pushed = push(&server, &token, &shared, &device, at, &record)?;
    assert_eq!(code(pushed)?.1, ErrorCode::Forbidden);
    Ok(())
}

#[test]
fn usage_rejects_retired_member_keys_but_accepts_the_successor() -> TestResult {
    let server = Server::memory()?;
    let (mut shared, mut editor, _) = setup(&server)?;
    let device = shared.device(&editor)?;
    let token = server.login(&shared.vault, &device)?;
    crate::usage::usage(&server, &shared.vault, &token)?;
    let new = UserKeyset::generate()?;
    let message = succession_message(
        shared.vault.id,
        &editor.id,
        &editor.keys.signing_key().verifying_key(),
        &new.signing_key().verifying_key(),
    );
    shared.by(
        &editor,
        Op::Succession {
            key: MemberKey {
                user_id: editor.id,
                public: new.public_key()?,
            },
            accepted: new.signing_key().sign(Purpose::Succession, &message),
            bounds: vec![Bound {
                device_id: device.id,
                accepted_until: 0,
            }],
        },
    )?;
    assert_eq!(
        shared.put(&server, &shared.creator_join()?)?,
        StatusCode::OK
    );
    let url = server.vault_url(shared.vault.id, "usage");
    assert_eq!(
        code(Server::authed(server.http.get(url), &token)?)?.1,
        ErrorCode::Forbidden
    );
    editor.keys = new;
    let successor = shared.device(&editor)?;
    let token = server.login(&shared.vault, &successor)?;
    assert_eq!(
        crate::usage::usage(&server, &shared.vault, &token)?.device_count,
        2
    );
    Ok(())
}

#[test]
fn frames_beyond_a_bound_are_refused() -> TestResult {
    let server = Server::memory()?;
    let (mut shared, editor, _) = setup(&server)?;
    let mut device = shared.device(&editor)?;
    let token = server.login(&shared.vault, &device)?;
    let frames = device.frames(2)?;
    assert_eq!(
        push(&server, &token, &shared, &device, Cursor::START, &frames)?.status(),
        StatusCode::OK
    );
    let bounds = vec![Bound {
        device_id: device.id,
        accepted_until: 2,
    }];
    shared.by_creator(Op::SetRole {
        user_id: editor.id,
        role: Role::Editor,
        bounds,
    })?;
    assert_eq!(
        shared.put(&server, &shared.creator_join()?)?,
        StatusCode::OK
    );
    let at = device.cursor;
    let entry = shared.entry_by_creator(Op::Remove {
        user_id: editor.id,
        bounds: Vec::new(),
    })?;
    let frame = device.frame(Payload::Membership(Box::new(entry)))?;
    let pushed = push(&server, &token, &shared, &device, at, &[frame])?;
    assert_eq!(code(pushed)?.1, ErrorCode::Forbidden);
    Ok(())
}

#[test]
fn join_replace_by_editor_is_refused() -> TestResult {
    let server = Server::memory()?;
    let (shared, editor, _) = setup(&server)?;
    let named = shared.join_by(editor.keys.signing_key(), Some(editor.id))?;
    assert_eq!(
        code(server.put_join(shared.vault.id, &named, None)?)?.1,
        ErrorCode::Forbidden
    );
    let unnamed = shared.join_by(editor.keys.signing_key(), None)?;
    assert_eq!(
        code(server.put_join(shared.vault.id, &unnamed, None)?)?.1,
        ErrorCode::Forbidden
    );
    Ok(())
}

#[test]
fn join_replace_dropping_an_entry_is_refused() -> TestResult {
    let server = Server::memory()?;
    let (shared, ..) = setup(&server)?;
    let mut join = shared.creator_join()?;
    join.entries
        .retain(|e| !matches!(e.op, Op::Add(_, Role::Viewer)));
    join.sign(shared.vault.user.signing_key())?;
    let response = server.put_join(shared.vault.id, &join, None)?;
    assert_eq!(
        code(response)?,
        (StatusCode::CONFLICT, ErrorCode::JoinConflict, None)
    );
    Ok(())
}

#[test]
fn second_owner_replaces_join_and_adds_member() -> TestResult {
    let server = Server::memory()?;
    let (mut shared, ..) = setup(&server)?;
    let (owner, newcomer) = (User::new(4)?, User::new(5)?);
    shared.by_creator(Op::Add(owner.key()?, Role::Owner))?;
    assert_eq!(
        shared.put(&server, &shared.creator_join()?)?,
        StatusCode::OK
    );
    shared.by(&owner, Op::Add(newcomer.key()?, Role::Editor))?;
    let join = shared.join_by(owner.keys.signing_key(), Some(owner.id))?;
    assert_eq!(shared.put(&server, &join)?, StatusCode::OK);
    server.login(&shared.vault, &shared.device(&newcomer)?)?;
    // The owner signs, but field 5 stays the creator's key.
    let mut forged = join.clone();
    forged.user_public = owner.keys.public_key()?;
    forged.sign(owner.keys.signing_key())?;
    assert_eq!(
        code(server.put_join(shared.vault.id, &forged, None)?)?.1,
        ErrorCode::JoinConflict
    );
    Ok(())
}

#[test]
fn legacy_vault_gains_membership_on_replace() -> TestResult {
    let server = Server::memory()?;
    let vault = Vault::new()?;
    assert_eq!(
        server.put_join(vault.id, &vault.join, None)?.status(),
        StatusCode::CREATED
    );
    let mut own = vault.device()?;
    let token = server.login(&vault, &own)?;
    let frames = own.frames(2)?;
    assert_eq!(
        server
            .push(&token, vault.id, own.id, Cursor::START, &frames)?
            .status(),
        StatusCode::OK
    );
    let mut shared = Shared::new(vault)?;
    let editor = User::new(1)?;
    shared.by_creator(Op::Add(editor.key()?, Role::Editor))?;
    assert_eq!(
        shared.put(&server, &shared.creator_join()?)?,
        StatusCode::OK
    );
    server.login(&shared.vault, &shared.device(&editor)?)?;
    server.login(&shared.vault, &own)?;
    Ok(())
}

#[test]
fn create_without_the_creators_genesis_conflicts() -> TestResult {
    let server = Server::memory()?;
    let shared = Shared::new(Vault::new()?)?;
    let stranger = User::new(9)?;
    let mut join = shared.vault.join.clone();
    join.entries = vec![Entry::sign(
        stranger.keys.signing_key(),
        shared.vault.id,
        Vec::new(),
        stranger.id,
        Op::Genesis(stranger.key()?),
        Timestamp(1),
    )?];
    join.sign(shared.vault.user.signing_key())?;
    let response = server.put_join(shared.vault.id, &join, None)?;
    assert_eq!(code(response)?.1, ErrorCode::JoinConflict);
    Ok(())
}

#[test]
fn only_an_owner_deletes_the_vault() -> TestResult {
    let server = Server::memory()?;
    let (shared, editor, _) = setup(&server)?;
    let vault = &shared.vault;
    let owner = vault.device()?;
    let owner_token = server.login(vault, &owner)?;
    let member = shared.device(&editor)?;
    let member_token = server.login(vault, &member)?;
    let url = server.url(&format!("vaults/{}", vault.id));
    let refused = Server::authed(server.http.delete(&url), &member_token)?;
    assert_eq!(code(refused)?.1, ErrorCode::Forbidden);
    let deleted = Server::authed(server.http.delete(&url), &owner_token)?;
    assert_eq!(deleted.status(), StatusCode::NO_CONTENT);
    let join = server.http.get(server.vault_url(vault.id, "join")).send()?;
    assert_eq!(join.status(), StatusCode::NOT_FOUND);
    // Sessions went with it.
    let again = Server::authed(server.http.delete(&url), &owner_token)?;
    assert_ne!(again.status(), StatusCode::NO_CONTENT);
    Ok(())
}

#[test]
fn snapshot_management_needs_owner_in_the_source_vault() -> TestResult {
    let server = Server::memory()?;
    let (shared, editor, viewer) = setup(&server)?;
    let url = server.vault_url(shared.vault.id, "shares");
    for user in [&editor, &viewer] {
        let token = server.login(&shared.vault, &shared.device(user)?)?;
        for request in [server.http.get(&url), server.http.post(&url).body(vec![0])] {
            let response = Server::authed(request, &token)?;
            assert_eq!(code(response)?.1, ErrorCode::Forbidden);
        }
    }
    Ok(())
}
