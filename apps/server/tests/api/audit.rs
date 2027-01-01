//! Access audit: log reads recorded, owners page through them
//! (`docs/tech/machine-secrets.md` § Access audit).

use reqwest::StatusCode;
use rs_pass_server::Config;
use rs_pass_sync_proto::server::{self as wire, AuditPage, ErrorCode};

use crate::shared::setup;
use crate::support::{
    Device, Server, TestResult, Vault, code, create_with_device, memory_config, vault_with_device,
};

fn audit(server: &Server, token: &str, vault: &Vault, query: &str) -> TestResult<AuditPage> {
    let response = audit_response(server, token, vault, query)?;
    assert_eq!(response.status(), StatusCode::OK, "audit");
    Ok(wire::decode(&response.bytes()?)?)
}

fn audit_response(
    server: &Server,
    token: &str,
    vault: &Vault,
    query: &str,
) -> TestResult<reqwest::blocking::Response> {
    let url = server.vault_url(vault.id, &format!("audit{query}"));
    Server::authed(server.http.get(url), token)
}

/// Push `count` frames of `device`'s log from its start.
fn push_new(
    server: &Server,
    token: &str,
    vault: &Vault,
    device: &mut Device,
    count: usize,
) -> TestResult {
    let at = device.cursor;
    let frames = device.frames(count)?;
    let pushed = server.push(token, vault.id, device.id, at, &frames)?;
    assert_eq!(pushed.status(), StatusCode::OK, "push");
    Ok(())
}

fn pull_ok(server: &Server, token: &str, vault: &Vault, device: &Device, after: u64) -> TestResult {
    let pulled = server.pull(token, vault.id, device.id, after)?;
    assert_eq!(pulled.status(), StatusCode::OK, "pull");
    Ok(())
}

#[test]
fn read_records_fetcher_range_and_items() -> TestResult {
    let server = Server::memory()?;
    let (vault, mut device, token) = vault_with_device(&server)?;
    push_new(&server, &token, &vault, &mut device, 4)?;
    pull_ok(&server, &token, &vault, &device, 0)?;
    pull_ok(&server, &token, &vault, &device, 2)?;
    // Nothing served: no entry.
    pull_ok(&server, &token, &vault, &device, 4)?;
    let entries = audit(&server, &token, &vault, "")?.entries;
    assert_eq!(entries.len(), 2);
    let (full, tail) = (&entries[0], &entries[1]);
    assert_eq!(full.device_id, device.id);
    assert_eq!(full.log_device, device.id);
    assert_eq!(full.user_id, None);
    assert_eq!(full.ip, "127.0.0.1");
    assert_eq!((full.after, full.until), (0, 4));
    assert_eq!(full.items, device.items);
    assert_eq!((tail.after, tail.until), (2, 4));
    assert_eq!(tail.items, device.items[1..]);
    assert!(tail.at_ms > full.at_ms);
    Ok(())
}

/// Frames stored before migration 0004 have no item id column value: the read decodes them.
#[test]
fn frames_without_stored_item_ids_are_audited_alike() -> TestResult {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("server.sqlite3");
    let server = Server::start(Config {
        database_url: db.display().to_string(),
        ..Config::default()
    })?;
    let (vault, mut device, token) = vault_with_device(&server)?;
    push_new(&server, &token, &vault, &mut device, 4)?;
    rusqlite::Connection::open(&db)?.execute("UPDATE frames SET item_id = NULL", [])?;
    pull_ok(&server, &token, &vault, &device, 0)?;
    let entries = audit(&server, &token, &vault, "")?.entries;
    assert_eq!(entries.len(), 1);
    assert_eq!((entries[0].after, entries[0].until), (0, 4));
    assert_eq!(entries[0].items, device.items);
    Ok(())
}

#[test]
fn ip_from_trusted_proxy_header() -> TestResult {
    let server = Server::start(Config {
        trust_forwarded_for: true,
        ..memory_config()
    })?;
    let (vault, mut device, token) = vault_with_device(&server)?;
    push_new(&server, &token, &vault, &mut device, 1)?;
    let url = server.vault_url(vault.id, &format!("devices/{}/log", device.id));
    let get = server
        .http
        .get(url)
        .header("x-forwarded-for", "203.0.113.7");
    assert_eq!(Server::authed(get, &token)?.status(), StatusCode::OK);
    let entries = audit(&server, &token, &vault, "")?.entries;
    assert_eq!(entries[0].ip, "203.0.113.7");
    Ok(())
}

#[test]
fn owner_reads_member_access_and_editor_is_refused() -> TestResult {
    let server = Server::memory()?;
    let (shared, editor, _) = setup(&server)?;
    let vault = &shared.vault;
    let mut owner = vault.device()?;
    let owner_token = server.login(vault, &owner)?;
    push_new(&server, &owner_token, vault, &mut owner, 3)?;
    let member = shared.device(&editor)?;
    let member_token = server.login(vault, &member)?;
    pull_ok(&server, &member_token, vault, &owner, 0)?;

    let entries = audit(&server, &owner_token, vault, "")?.entries;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].device_id, member.id);
    assert_eq!(entries[0].user_id, Some(editor.id));
    assert_eq!(entries[0].log_device, owner.id);
    assert_eq!(entries[0].items, owner.items);

    let refused = audit_response(&server, &member_token, vault, "")?;
    assert_eq!(
        code(refused)?,
        (StatusCode::FORBIDDEN, ErrorCode::Forbidden, None)
    );
    Ok(())
}

#[test]
fn other_vaults_session_is_refused() -> TestResult {
    let server = Server::memory()?;
    let (vault, ..) = vault_with_device(&server)?;
    let (_, _, other_token) = vault_with_device(&server)?;
    let refused = audit_response(&server, &other_token, &vault, "")?;
    assert_eq!(code(refused)?.1, ErrorCode::Forbidden);
    Ok(())
}

#[test]
fn after_and_limit_page_oldest_first() -> TestResult {
    let server = Server::memory()?;
    let (vault, mut device, token) = vault_with_device(&server)?;
    push_new(&server, &token, &vault, &mut device, 3)?;
    for after in 0..3 {
        pull_ok(&server, &token, &vault, &device, after)?;
    }
    let all = audit(&server, &token, &vault, "")?.entries;
    let afters: Vec<u64> = all.iter().map(|e| e.after).collect();
    assert_eq!(afters, [0, 1, 2]);
    let first = audit(&server, &token, &vault, "?limit=2")?.entries;
    assert_eq!(first, all[..2]);
    let rest = audit(
        &server,
        &token,
        &vault,
        &format!("?after={}", first[1].at_ms),
    )?;
    assert_eq!(rest.entries, all[2..]);
    let response = audit_response(&server, &token, &vault, "?limit=x")?;
    assert_eq!(code(response)?.1, ErrorCode::Invalid);
    Ok(())
}

/// Entries older than `audit_days` go at the first insert after start; 0 keeps them.
#[test]
fn retention_prunes_old_entries() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("server.sqlite3");
    let config = |audit_days| Config {
        database_url: path.display().to_string(),
        audit_days,
        ..memory_config()
    };
    let backdate = || -> TestResult {
        let db = rusqlite::Connection::open(&path)?;
        db.execute("UPDATE audit SET at_ms = 1000 + id", [])?;
        Ok(())
    };
    let (vault, mut device) = {
        let server = Server::start(config(1))?;
        let (vault, mut device, token) = create_with_device(&server, Vault::new()?)?;
        push_new(&server, &token, &vault, &mut device, 2)?;
        pull_ok(&server, &token, &vault, &device, 0)?;
        (vault, device)
    };
    backdate()?;

    let server = Server::start(config(0))?;
    let token = server.login(&vault, &device)?;
    pull_ok(&server, &token, &vault, &device, 1)?;
    assert_eq!(audit(&server, &token, &vault, "")?.entries.len(), 2);
    drop(server);
    backdate()?;

    let server = Server::start(config(1))?;
    let token = server.login(&vault, &device)?;
    push_new(&server, &token, &vault, &mut device, 1)?;
    pull_ok(&server, &token, &vault, &device, 2)?;
    let entries = audit(&server, &token, &vault, "")?.entries;
    assert_eq!(entries.len(), 1);
    assert_eq!((entries[0].after, entries[0].until), (2, 3));
    Ok(())
}

#[test]
fn rows_per_vault_are_capped_newest_kept() -> TestResult {
    let server = Server::start(Config {
        audit_max_rows: 3,
        ..memory_config()
    })?;
    let (vault, mut device, token) = vault_with_device(&server)?;
    push_new(&server, &token, &vault, &mut device, 6)?;
    for after in 0..5 {
        pull_ok(&server, &token, &vault, &device, after)?;
    }
    let entries = audit(&server, &token, &vault, "")?.entries;
    assert_eq!(entries.len(), 3);
    let afters: Vec<u64> = entries.iter().map(|e| e.after).collect();
    assert_eq!(afters, [2, 3, 4], "oldest dropped");
    Ok(())
}
