//! Two independent relay instances with the same file-backed SQLite store.

#[path = "api/support.rs"]
#[expect(
    dead_code,
    reason = "The API fixture also supports unrelated relay routes"
)]
mod support;

use reqwest::StatusCode;
use rs_pass_crypto::UserKeyset;
use rs_pass_model::{DeviceId, Timestamp};
use rs_pass_server::Config;
use rs_pass_sync_proto::membership::{Entry, MemberKey, Membership, Op, Role};
use rs_pass_sync_proto::{DeviceCert, DeviceLabel};
use serde_json::Value;
use support::{Device, Server, TestResult, Vault};

const ADMIN: &str = "registration-fixture-operator-0123456789";

fn add(vault: &mut Vault, op: Op) -> TestResult {
    let parents = Membership::from_entries(vault.join.entries.iter().cloned())?.heads();
    vault.join.entries.push(Entry::sign(
        vault.user.signing_key(),
        vault.id,
        parents,
        vault.join.user_id,
        op,
        Timestamp(1),
    )?);
    vault.join.sign(vault.user.signing_key())?;
    Ok(())
}

fn service_role(server: &Server, vault: &Vault, device: &Device) -> TestResult<Value> {
    let page = server
        .http
        .get(format!(
            "http://{}/admin/api/vaults/{}/devices",
            server.addr, vault.id
        ))
        .bearer_auth(ADMIN)
        .send()?
        .error_for_status()?;
    let page: Value = serde_json::from_slice(&page.bytes()?)?;
    let row = page["devices"]
        .as_array()
        .expect("devices")
        .iter()
        .find(|row| row["id"] == device.id.to_string())
        .expect("service device");
    Ok(row["service"]["role"].clone())
}

#[test]
fn registering_the_same_id_again_refreshes_login_and_admin_on_both_instances() -> TestResult {
    let dir = tempfile::tempdir()?;
    let start = || {
        Server::start(Config {
            database_url: dir.path().join("relay.sqlite").display().to_string(),
            admin_token: Some(ADMIN.into()),
            ..Config::default()
        })
    };
    let a = start()?;
    let mut vault = Vault::new()?;
    let genesis = MemberKey {
        user_id: vault.join.user_id,
        public: vault.join.user_public.clone(),
    };
    add(&mut vault, Op::Genesis(genesis))?;
    let account = UserKeyset::generate()?;
    let member = [7; 16];
    let service = MemberKey {
        user_id: member,
        public: account.public_key()?,
    };
    add(&mut vault, Op::Add(service, Role::Viewer))?;
    let mut device = Device::certified_by(
        vault.id,
        account.signing_key(),
        Some(member),
        DeviceId::new_random(),
    )?;
    device.cert = DeviceCert::issue_as(
        account.signing_key(),
        Some(member),
        device.id,
        &device.key.verifying_key(),
        Timestamp(1),
        DeviceLabel {
            name: Some("fixture".to_owned()),
            platform: Some("service".to_owned()),
        },
    )?;
    assert_eq!(
        a.put_join(vault.id, &vault.join, None)?.status(),
        StatusCode::CREATED
    );
    a.login(&vault, &device)?;
    assert_eq!(service_role(&a, &vault, &device)?, "viewer");

    let b = start()?;
    let owner = b.login(&vault, &vault.device()?)?;
    let delete = b.http.delete(b.url(&format!("vaults/{}", vault.id)));
    assert_eq!(
        Server::authed(delete, &owner)?.status(),
        StatusCode::NO_CONTENT
    );
    add(
        &mut vault,
        Op::SetRole {
            user_id: member,
            role: Role::Editor,
            bounds: vec![],
        },
    )?;
    let new = UserKeyset::generate()?;
    let added = MemberKey {
        user_id: [8; 16],
        public: new.public_key()?,
    };
    let other = Device::certified_by(
        vault.id,
        new.signing_key(),
        Some(added.user_id),
        DeviceId::new_random(),
    )?;
    add(&mut vault, Op::Add(added, Role::Viewer))?;
    assert_eq!(
        b.put_join(vault.id, &vault.join, None)?.status(),
        StatusCode::CREATED
    );
    b.login(&vault, &device)?;
    for server in [&b, &a] {
        let challenge = server.challenge(vault.id, other.id)?;
        let response = server.session(vault.id, &other.answer(vault.id, &challenge, true))?;
        assert_eq!(
            (response.status(), service_role(server, &vault, &device)?),
            (StatusCode::OK, Value::from("editor")),
        );
    }
    Ok(())
}
