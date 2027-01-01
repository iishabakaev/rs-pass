//! Admin token submits a change. Current vault owner authorizes its exact scope.

use reqwest::StatusCode;
use reqwest::blocking::Response;
use rs_pass_crypto::{SigningKey, UserKeyset};
use rs_pass_model::{DeviceId, Timestamp};
use rs_pass_sync_proto::admin::{AdminAction, AdminChange};
use rs_pass_sync_proto::membership::{Entry, KeyEpoch, MemberKey, Membership, Op, Role, Wrap};
use rs_pass_sync_proto::server::{CONTENT_TYPE, ErrorCode};
use rs_pass_sync_proto::{Cursor, DeviceCert, DeviceLabel, JoinInfo};
use serde_json::Value;

use crate::admin::{self, ADMIN, assert_private, url};
use crate::support::{Device, Server, TestResult, Vault, code};

const SERVICE_MEMBER: [u8; 16] = [42; 16];

#[test]
fn signed_revocation_requires_the_operator_and_current_owner_and_keeps_history() -> TestResult {
    let server = server()?;
    let vault = Vault::new()?;
    assert_eq!(
        server.put_join(vault.id, &vault.join, None)?.status(),
        StatusCode::CREATED
    );
    let reader = vault.device()?;
    let reader_token = server.login(&vault, &reader)?;
    let mut target = vault.device()?;
    let target_token = server.login(&vault, &target)?;
    let frames = target.frames(2)?;
    let pushed = server.push(&target_token, vault.id, target.id, Cursor::START, &frames)?;
    assert_eq!(pushed.status(), StatusCode::OK);
    let revocation = vault.revocation(target.id, target.cursor.seq)?;
    let mut history = membership_genesis(&vault)?;
    rotate(&vault, &mut history, 2, None)?;
    let mut replacement = signed_join(&vault, &history, 2)?;
    replacement.revocations.push(revocation);
    replacement.sign(vault.user.signing_key())?;
    let change = || {
        approval(
            &vault,
            target.id,
            AdminAction::RevokeDevice,
            &vault.join,
            &replacement,
        )
    };
    let endpoint = endpoint(&server, &vault, target.id, "revoke-device");
    let approved = change()?.sign(vault.user.signing_key())?;
    let unauthorized = server.http.put(&endpoint).body(approved.clone()).send()?;
    assert_private(&unauthorized);
    assert_eq!(code(unauthorized)?.1, ErrorCode::Unauthorized);
    let wrong_owner = change()?.sign(&SigningKey::generate()?)?;
    assert_eq!(
        code(submit(&server, &endpoint, wrong_owner)?)?.1,
        ErrorCode::Forbidden
    );
    let other_target = self::endpoint(&server, &vault, reader.id, "revoke-device");
    assert_eq!(
        code(submit(&server, &other_target, approved.clone())?)?.1,
        ErrorCode::Invalid
    );
    let changed = submit(&server, &endpoint, approved.clone())?;
    assert_private(&changed);
    assert_eq!(changed.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        code(submit(&server, &endpoint, approved)?)?.1,
        ErrorCode::JoinConflict
    );
    let heads = server.vault_url(vault.id, "heads");
    assert_eq!(
        code(Server::authed(server.http.get(heads), &target_token)?)?.1,
        ErrorCode::Revoked
    );
    assert_eq!(
        code(server.pull(&target_token, vault.id, target.id, 0)?)?.1,
        ErrorCode::Revoked
    );
    assert_eq!(
        server.pull(&reader_token, vault.id, target.id, 0)?.status(),
        StatusCode::OK
    );
    let devices = devices(&server, &vault)?;
    assert_eq!(row(&devices, target.id)["revoked"], true);
    let challenge = server.challenge(vault.id, target.id)?;
    assert_eq!(
        code(server.session(vault.id, &target.answer(vault.id, &challenge, true))?)?.1,
        ErrorCode::Revoked
    );
    Ok(())
}

#[test]
fn signed_service_grant_role_and_removal_control_service_access() -> TestResult {
    let server = server()?;
    let vault = Vault::new()?;
    assert_eq!(
        server.put_join(vault.id, &vault.join, None)?.status(),
        StatusCode::CREATED
    );
    let (mut service, mut history, grant) = grant_service(&server, &vault)?;
    let token = server.login(&vault, &service)?;
    let page = devices(&server, &vault)?;
    let row_for_service = row(&page, service.id);
    assert_eq!(row_for_service["service"]["label"], "CI test account");
    assert_eq!(row_for_service["service"]["role"], "viewer");
    assert!(row_for_service.get("cert").is_none());
    let frames = service.frames(2)?;
    let push = || server.push(&token, vault.id, service.id, Cursor::START, &frames);
    assert_eq!(code(push()?)?.1, ErrorCode::Forbidden);

    add(
        &vault,
        &mut history,
        Op::SetRole {
            user_id: SERVICE_MEMBER,
            role: Role::Editor,
            bounds: Vec::new(),
        },
    )?;
    let role = signed_join(&vault, &history, 2)?;
    let change = approval(
        &vault,
        service.id,
        AdminAction::SetServiceRole(Role::Editor),
        &grant,
        &role,
    )?;
    let role_url = endpoint(&server, &vault, service.id, "set-service-role?role=editor");
    assert_eq!(
        submit(&server, &role_url, change.sign(vault.user.signing_key())?)?.status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        row(&devices(&server, &vault)?, service.id)["service"]["role"],
        "editor"
    );
    assert_eq!(push()?.status(), StatusCode::OK);

    add(
        &vault,
        &mut history,
        Op::Remove {
            user_id: SERVICE_MEMBER,
            bounds: Vec::new(),
        },
    )?;
    rotate(&vault, &mut history, 3, None)?;
    let removal = signed_join(&vault, &history, 3)?;
    let change = approval(
        &vault,
        service.id,
        AdminAction::RemoveService,
        &role,
        &removal,
    )?;
    let remove_url = endpoint(&server, &vault, service.id, "remove-service");
    assert_eq!(
        submit(&server, &remove_url, change.sign(vault.user.signing_key())?)?.status(),
        StatusCode::NO_CONTENT
    );
    let heads = server.vault_url(vault.id, "heads");
    assert_eq!(
        code(Server::authed(server.http.get(heads), &token)?)?.1,
        ErrorCode::Forbidden
    );
    let challenge = server.challenge(vault.id, service.id)?;
    assert_eq!(
        code(server.session(vault.id, &service.answer(vault.id, &challenge, true))?)?.1,
        ErrorCode::Forbidden
    );
    assert_eq!(
        row(&devices(&server, &vault)?, service.id)["service"]["removed"],
        true
    );
    Ok(())
}

fn grant_service(server: &Server, vault: &Vault) -> TestResult<(Device, Membership, JoinInfo)> {
    let account = UserKeyset::generate()?;
    let member = SERVICE_MEMBER;
    let mut service = Device::certified_by(
        vault.id,
        account.signing_key(),
        Some(member),
        DeviceId::new_random(),
    )?;
    service.cert = DeviceCert::issue_as(
        account.signing_key(),
        Some(member),
        service.id,
        &service.key.verifying_key(),
        Timestamp(1),
        DeviceLabel {
            name: Some("CI test account".to_owned()),
            platform: Some("service".to_owned()),
        },
    )?;
    let mut history = membership_genesis(vault)?;
    add(
        vault,
        &mut history,
        Op::Add(
            MemberKey {
                user_id: member,
                public: account.public_key()?,
            },
            Role::Viewer,
        ),
    )?;
    rotate(vault, &mut history, 2, Some(member))?;
    let grant = signed_join(vault, &history, 2)?;
    let mut change = approval(
        vault,
        service.id,
        AdminAction::GrantService(Role::Viewer),
        &vault.join,
        &grant,
    )?;
    change.certificate = Some(service.cert.to_cbor()?);
    let approved = change.sign(vault.user.signing_key())?;
    let incorrect = endpoint(server, vault, service.id, "grant-service?role=editor");
    assert_eq!(
        code(submit(server, &incorrect, approved.clone())?)?.1,
        ErrorCode::Invalid
    );
    let grant_url = endpoint(server, vault, service.id, "grant-service?role=viewer");
    assert_eq!(
        submit(server, &grant_url, approved)?.status(),
        StatusCode::NO_CONTENT
    );
    Ok((service, history, grant))
}

fn approval(
    vault: &Vault,
    device: DeviceId,
    action: AdminAction,
    old: &JoinInfo,
    new: &JoinInfo,
) -> TestResult<AdminChange> {
    Ok(AdminChange {
        vault: vault.id,
        device,
        action,
        owner: old.user_id,
        base: AdminChange::base_digest(old)?,
        join: new.to_cbor()?,
        certificate: None,
    })
}

fn server() -> TestResult<Server> {
    Server::start(rs_pass_server::Config {
        database_url: crate::support::memory_config().database_url,
        ..admin::config()
    })
}

fn endpoint(server: &Server, vault: &Vault, device: DeviceId, action: &str) -> String {
    url(
        server,
        &format!(
            "/admin/api/vaults/{}/devices/{device}/owner-change/{action}",
            vault.id
        ),
    )
}

fn submit(server: &Server, endpoint: &str, bytes: Vec<u8>) -> TestResult<Response> {
    Ok(server
        .http
        .put(endpoint)
        .bearer_auth(ADMIN)
        .header("content-type", CONTENT_TYPE)
        .body(bytes)
        .send()?)
}

fn devices(server: &Server, vault: &Vault) -> TestResult<Value> {
    let response = server
        .http
        .get(url(
            server,
            &format!("/admin/api/vaults/{}/devices", vault.id),
        ))
        .bearer_auth(ADMIN)
        .send()?;
    assert_eq!(response.status(), StatusCode::OK);
    Ok(serde_json::from_slice(&response.bytes()?)?)
}

fn row(devices: &Value, id: DeviceId) -> &Value {
    let id = id.to_string();
    devices["devices"]
        .as_array()
        .expect("device rows")
        .iter()
        .find(|row| row["id"] == id)
        .expect("registered device")
}

fn add(vault: &Vault, history: &mut Membership, op: Op) -> TestResult {
    history.insert(Entry::sign(
        vault.user.signing_key(),
        vault.id,
        history.heads(),
        vault.join.user_id,
        op,
        Timestamp(1),
    )?)?;
    Ok(())
}

fn membership_genesis(vault: &Vault) -> TestResult<Membership> {
    let mut history = Membership::default();
    add(
        vault,
        &mut history,
        Op::Genesis(MemberKey {
            user_id: vault.join.user_id,
            public: vault.join.user_public.clone(),
        }),
    )?;
    rotate(vault, &mut history, vault.join.epoch, None)?;
    Ok(history)
}

fn rotate(
    vault: &Vault,
    history: &mut Membership,
    epoch: u32,
    member: Option<[u8; 16]>,
) -> TestResult {
    let wraps = [Some(vault.join.user_id), member]
        .into_iter()
        .flatten()
        .map(|user_id| Wrap {
            user_id,
            vault_key: vault.join.wrapped_vault_key.clone(),
        })
        .collect();
    add(
        vault,
        history,
        Op::Rotate(KeyEpoch {
            epoch,
            wraps,
            index_key: vault.join.wrapped_index_key.clone(),
            retired: Vec::new(),
        }),
    )
}

fn signed_join(vault: &Vault, history: &Membership, epoch: u32) -> TestResult<JoinInfo> {
    vault.next_join(|join| {
        join.epoch = epoch;
        join.entries = history.entries().cloned().collect();
    })
}
