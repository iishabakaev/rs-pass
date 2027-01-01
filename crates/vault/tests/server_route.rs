//! A server prefix belongs to the local connection, including after a move or a restore.
#[path = "server_route/detach.rs"]
mod detach;
#[path = "server_route/relay.rs"]
mod relay;

use std::path::Path;
use std::time::Duration;

use relay::Relay;
use rs_pass_model::UrlRule;
use rs_pass_sync_client::ServerTransport;
use rs_pass_vault::{Error, Result, Role, SyncMethod, Vault, backup, new_login, restore};
use secrecy::{ExposeSecret as _, SecretString};

const MARKER: &str = "synthetic-route-must-stay-local";

fn no_plaintext(file: &Path) {
    let bytes = std::fs::read(file).unwrap();
    assert!(!bytes.windows(MARKER.len()).any(|s| s == MARKER.as_bytes()));
}

fn check_copy(vault: &Vault, file: &Path, url: &str) -> Result<()> {
    assert!(!format!("{vault:?}").contains(MARKER));
    assert!(!vault.sync_server_label()?.unwrap().contains(MARKER));
    let copy = file.with_extension("backup");
    backup(file, &copy)?;
    no_plaintext(file);
    no_plaintext(&copy);
    let restored = file.with_extension("restored");
    restore(&copy, &restored)?;
    let mut reopened = Vault::unlock_with_key(&restored, vault.kek())?;
    assert_eq!(reopened.restore_pending()?, [SyncMethod::Server]);
    assert_eq!(reopened.sync_server()?.as_deref(), Some(url));
    assert!(reopened.sync_now()?.errors.is_empty());
    assert!(!reopened.sync_recovering()?);
    Ok(())
}

#[test]
fn encrypted_route_survives_join_rotation_and_restore() -> Result<()> {
    let dir = tempfile::tempdir().unwrap();
    let path = |name| dir.path().join(name);
    let relay = Relay::start(&path("relay.db"));
    let url = format!("{}/sync/{MARKER}", relay.url);
    let pass = SecretString::from("route fixture");
    let (mut owner, kit) = Vault::create_for_tests(&path("owner"), &pass)?;
    owner.sync_attach_server(&url, None)?;
    owner.sync_now()?;
    let target = owner.sync_target()?;
    let join = target.fetch_join()?;
    let round = owner.sync_prepare_at(&target, join.as_ref())?;
    assert!(!format!("{target:?} {round:?}").contains(MARKER));
    check_copy(&owner, &path("owner"), &url)?;
    let mut next = Vault::join_server(&url, owner.id(), &path("peer"), &pass, &kit.secret_key)?;
    check_copy(&next, &path("peer"), &url)?;
    let (member, _) = Vault::create_for_tests(&path("member"), &pass)?;
    owner.share(member.member_key(), Role::Editor)?;
    owner.sync_now()?;
    next.sync_now()?;
    let shared = member.join_shared_server(member.kek(), &url, owner.id(), &path("shared"))?;
    check_copy(&shared, &path("shared"), &url)?;
    no_plaintext(&path("owner"));
    no_plaintext(&path("peer"));
    let service = owner.create_service_account("test service", Role::Viewer)?;
    owner.sync_now()?;
    let account = rs_pass_vault::ServiceAccount::parse(&service)?;
    assert!(!format!("{account:?}").contains(MARKER));
    let cache = account.open(owner.id(), &path("cache"))?;
    assert_eq!(cache.sync_server()?.as_deref(), Some(url.as_str()));
    for entry in path("cache").read_dir().unwrap() {
        no_plaintext(&entry.unwrap().path().join("cache.rspass"));
    }
    relay.stop();
    Ok(())
}

#[test]
fn migrating_a_legacy_address_then_changing_servers_keeps_the_prefix() -> Result<()> {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("old");
    let relay = Relay::start(&dir.path().join("relay.db"));
    let old = format!("{}/sync/{MARKER}", relay.url);
    let (mut vault, _) = Vault::create_for_tests(&file, &SecretString::from("fixture"))?;
    let db = rusqlite::Connection::open(&file)?;
    db.execute(
        "INSERT INTO meta(key,value) VALUES ('sync.server',?1)",
        [&old],
    )?;
    assert!(Vault::server_migration_required(&file)?);
    db.execute_batch(
        "CREATE TRIGGER pause BEFORE UPDATE ON meta WHEN NEW.key='sync.server'
        BEGIN SELECT RAISE(ABORT,'pause'); END;",
    )?;
    assert!(vault.sync_server().is_err());
    assert!(Vault::server_migration_required(&file)?);
    db.execute_batch("DROP TRIGGER pause")?;
    assert_eq!(vault.sync_server()?.as_deref(), Some(old.as_str()));
    assert!(!Vault::server_migration_required(&file)?);
    no_plaintext(&file);
    vault.sync_attach_server(&old, None)?;
    vault.sync_now()?;
    check_copy(&vault, &file, &old)?;
    let new = format!("{}/team/one%20two/sync/{}", relay.url, "a".repeat(64));
    assert!(matches!(
        vault.sync_attach_server(&new, None),
        Err(Error::AlreadyAttached)
    ));
    vault.sync_detach_method(SyncMethod::Server)?;
    assert!(vault.sync_server()?.is_none());
    vault.sync_attach_server(&new, None)?;
    vault.sync_now()?;
    let mut vault = Vault::unlock_with_key(&file, vault.kek())?;
    let item = new_login(
        "https://example.test",
        "login",
        "sample",
        None,
        UrlRule::Domain,
    )
    .unwrap();
    let id = item.id;
    vault.put(item)?;
    let issued = vault.issue_share_link(id, Duration::from_secs(60), 1, None)?;
    assert!(
        issued
            .link
            .expose_secret()
            .starts_with(&format!("{new}/share/#"))
    );
    assert!(!issued.link.expose_secret().contains(MARKER));
    vault.revoke_snapshot_share(issued.id)?;
    let copy = dir.path().join("moved");
    backup(&file, &copy)?;
    no_plaintext(&file);
    no_plaintext(&copy);
    assert_eq!(
        Vault::unlock_with_key(&copy, vault.kek())?
            .sync_server()?
            .as_deref(),
        Some(new.as_str())
    );
    relay.stop();
    Ok(())
}

#[test]
fn rekey_keeps_the_connection_under_the_new_local_key() -> Result<()> {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("owner");
    let relay = Relay::start(&dir.path().join("relay.db"));
    let url = format!("{}/project/{MARKER}", relay.url);
    let pass = SecretString::from("fixture");
    let (mut owner, kit) = Vault::create_for_tests(&file, &pass)?;
    owner.sync_attach_server(&url, None)?;
    owner.sync_now()?;
    drop(owner);
    let switched =
        rs_pass_vault::rekey_account(std::slice::from_ref(&file), &pass, &kit.secret_key)?;
    assert!(switched.not_rekeyed.is_empty());
    let mut owner = Vault::unlock(&file, &pass, &switched.kit.secret_key)?;
    owner.sync_now()?;
    check_copy(&owner, &file, &url)?;
    relay.stop();
    Ok(())
}

#[test]
fn transport_debug_and_network_errors_omit_the_route() -> Result<()> {
    let dir = tempfile::tempdir().unwrap();
    let (vault, _) =
        Vault::create_for_tests(&dir.path().join("device"), &SecretString::from("fixture"))?;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/sync/{MARKER}", listener.local_addr().unwrap());
    drop(listener);
    let transport = ServerTransport::open(&url, vault.id())?;
    assert!(!format!("{transport:?}").contains(MARKER));
    let err = rs_pass_sync_client::Transport::read_join(&transport).unwrap_err();
    assert!(!format!("{err:?} {err}").contains(MARKER));
    Ok(())
}

#[test]
fn locked_legacy_backup_waits_for_a_verified_unlock() -> Result<()> {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("old");
    let copy = dir.path().join("copy");
    let pass = SecretString::from("fixture");
    let (vault, kit) = Vault::create_for_tests(&file, &pass)?;
    drop(vault);
    let old = format!("https://sync.example/sync/{MARKER}");
    let db = rusqlite::Connection::open(&file)?;
    db.execute(
        "INSERT INTO meta(key,value) VALUES ('sync.server',?1)",
        [&old],
    )?;
    drop(db);
    assert!(backup(&file, &copy).is_err());
    assert!(!copy.exists());
    assert!(Vault::server_migration_required(&file)?);
    let vault = Vault::unlock(&file, &pass, &kit.secret_key)?;
    no_plaintext(&file);
    assert!(!Vault::server_migration_required(&file)?);
    backup(&file, &copy)?;
    no_plaintext(&copy);
    let copied = Vault::unlock_with_key(&copy, vault.kek())?;
    assert_eq!(copied.sync_server()?.as_deref(), Some(old.as_str()));
    Ok(())
}
