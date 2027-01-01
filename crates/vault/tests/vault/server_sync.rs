//! Devices syncing one vault through an in-process sync server (`apps/server`).

mod diagnostics;
mod hotp;
mod push;
mod retention;
mod roles;

use rs_pass_crypto::SecretKey;
use rs_pass_model::{Item, ItemId, ItemKind, Login, SecretText, Timestamp, VaultId};
use rs_pass_vault::{Error, Result, Vault};
use secrecy::SecretString;
use std::path::{Path, PathBuf};

fn io(e: impl std::fmt::Display) -> Error {
    Error::KeyStore(e.to_string())
}

/// In-process relay; stops and frees its port on drop.
struct TestServer {
    url: String,
    addr: std::net::SocketAddr,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl TestServer {
    fn start(database: &Path) -> Result<Self> {
        Self::start_at(database, "127.0.0.1:0")
    }

    fn start_at(database: &Path, addr: &str) -> Result<Self> {
        Self::start_url(database.display().to_string(), addr)
    }

    fn start_url(database_url: String, addr: &str) -> Result<Self> {
        let config = rs_pass_server::Config {
            database_url,
            ..rs_pass_server::Config::default()
        };
        Self::configured(config, addr)
    }

    fn configured(config: rs_pass_server::Config, addr: &str) -> Result<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(io)?;
        let listener = runtime
            .block_on(tokio::net::TcpListener::bind(addr))
            .map_err(io)?;
        let addr = listener.local_addr().map_err(io)?;
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let thread = std::thread::spawn(move || {
            runtime.block_on(async move {
                tokio::select! {
                    _ = rs_pass_server::serve(listener, config) => {}
                    _ = stopped => {}
                }
            });
        });
        Ok(Self {
            url: format!("http://{addr}"),
            addr,
            stop: Some(stop),
            thread: Some(thread),
        })
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

struct Setup {
    server: TestServer,
    dir: tempfile::TempDir,
    password: SecretString,
    secret_key: SecretKey,
}

impl Setup {
    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn database(&self) -> PathBuf {
        self.path("server.db")
    }

    /// Device A creates and attaches; device B joins.
    fn two_devices() -> Result<(Self, Vault, Vault)> {
        let dir = tempfile::tempdir().map_err(io)?;
        let server = TestServer::start(&dir.path().join("server.db"))?;
        let password = SecretString::from("correct horse");
        let (mut a, kit) = Vault::create_for_tests(&dir.path().join("a.rspass"), &password)?;
        a.sync_attach_server(&server.url, None)?;
        a.sync_now()?;
        let setup = Self {
            dir,
            server,
            password,
            secret_key: kit.secret_key,
        };
        let b = setup.join("b.rspass", a.id())?;
        Ok((setup, a, b))
    }

    fn join(&self, name: &str, vault: VaultId) -> Result<Vault> {
        Vault::join_server(
            &self.server.url,
            vault,
            &self.path(name),
            &self.password,
            &self.secret_key,
        )
    }
}

#[test]
fn server_join_preserves_a_destination_created_during_fetch() -> Result<()> {
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::net::TcpListener;
    use std::time::Duration;

    use rs_pass_sync_client::{ServerTransport, Transport as _};

    const ORIGINAL: &[u8] = b"another process owns this path";
    let (setup, owner, _) = Setup::two_devices()?;
    let vault = owner.id();
    let join = ServerTransport::open(&setup.server.url, vault)?
        .read_join()?
        .expect("published join")
        .to_cbor()?;
    let listener = TcpListener::bind("127.0.0.1:0").map_err(io)?;
    let url = format!("http://{}", listener.local_addr().map_err(io)?);
    let local = setup.path("appeared.rspass");
    let appeared = local.clone();
    let respond = std::thread::spawn(move || -> std::io::Result<()> {
        let (mut client, _) = listener.accept()?;
        client.set_read_timeout(Some(Duration::from_secs(5)))?;
        let mut request = BufReader::new(&client);
        loop {
            let mut line = String::new();
            if request.read_line(&mut line)? == 0 || line == "\r\n" {
                break;
            }
        }
        std::fs::write(&appeared, ORIGINAL)?;
        write!(
            client,
            "HTTP/1.1 200 OK\r\nContent-Type: application/cbor\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            join.len()
        )?;
        client.write_all(&join)
    });
    let result = Vault::join_server(&url, vault, &local, &setup.password, &setup.secret_key);
    respond.join().expect("scripted join server").map_err(io)?;
    assert!(matches!(result, Err(Error::Exists(path)) if path == local));
    assert_eq!(std::fs::read(&local).map_err(io)?, ORIGINAL);
    Ok(())
}

fn login(vault: VaultId, title: &str, password: &str) -> Item {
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
        kind: ItemKind::Login(Login {
            password: Some(SecretText::from(password.to_owned())),
            ..Login::default()
        }),
    }
}

fn password(item: &Item) -> Option<&str> {
    match &item.kind {
        ItemKind::Login(l) => l.password.as_ref().map(SecretText::expose),
        _ => None,
    }
}

fn current(vault: &Vault) -> Result<rs_pass_model::DeviceId> {
    let me = vault.devices()?.into_iter().find(|d| d.current);
    me.map(|d| d.id).ok_or(Error::Format)
}

#[test]
fn two_devices_sync_both_ways() -> Result<()> {
    let (_setup, mut a, mut b) = Setup::two_devices()?;
    let from_a = login(a.id(), "from a", "pa");
    let first_id = from_a.id;
    a.put(from_a)?;
    assert_eq!(a.sync_now()?.pushed, 1);
    assert_eq!(b.sync_now()?.pulled, 1);
    assert_eq!(password(&b.get(first_id)?), Some("pa"));

    let from_b = login(b.id(), "from b", "pb");
    let second_id = from_b.id;
    b.put(from_b)?;
    b.sync_now()?;
    let report = a.sync_now()?;
    assert_eq!((report.pulled, report.errors.len()), (1, 0));
    assert_eq!(password(&a.get(second_id)?), Some("pb"));
    assert_eq!(a.devices()?.len(), 2);
    Ok(())
}

#[test]
fn server_usage_runs_without_the_vault_and_leaves_sync_state_untouched() -> Result<()> {
    let (setup, mut a, mut b) = Setup::two_devices()?;
    let item = login(a.id(), "pending", "p");
    let item_id = item.id;
    a.put(item)?;
    let before = a.devices()?;
    let request = a.sync_server_transport()?.ok_or(Error::NotAttached)?;
    drop(a);
    let usage = std::thread::spawn(move || request.usage())
        .join()
        .map_err(|_| io("usage thread failed"))??
        .ok_or(Error::Format)?;
    assert!(usage.stored_bytes > 0);
    assert_eq!(usage.quota_bytes, 1024 * 1024 * 1024);
    assert_eq!(usage.device_count, 2);
    assert_eq!(usage.device_limit, 64);
    let mut a = Vault::unlock(&setup.path("a.rspass"), &setup.password, &setup.secret_key)?;
    assert_eq!(a.devices()?, before, "usage does not update last sync");
    assert_eq!(b.sync_now()?.pulled, 0, "pending record was not pushed");
    assert_eq!(a.sync_now()?.pushed, 1);
    assert_eq!(b.sync_now()?.pulled, 1);
    assert_eq!(b.get(item_id)?.title, "pending");
    Ok(())
}

#[test]
fn server_restored_from_old_backup_is_refused() -> Result<()> {
    let (mut setup, mut a, mut b) = Setup::two_devices()?;
    let a_id = current(&a)?;
    let backup = setup.path("backup.db");
    rusqlite::Connection::open(setup.database())?
        .execute("VACUUM INTO ?1", [backup.display().to_string()])?;
    a.put(login(a.id(), "after backup", "p"))?;
    a.sync_now()?;
    assert_eq!(b.sync_now()?.pulled, 1);

    // Reopen the backup at the same address without reusing the original database's WAL.
    let addr = setup.server.addr.to_string();
    let placeholder = TestServer::start(&setup.path("placeholder.db"))?;
    drop(std::mem::replace(&mut setup.server, placeholder));
    setup.server = TestServer::start_at(&backup, &addr)?;
    let report = b.sync_now()?;
    assert!(
        report.errors.iter().any(|(device, error)| {
            *device == a_id && matches!(error, Error::Proto(rs_pass_sync_proto::Error::Rollback))
        }),
        "{report:?}"
    );
    Ok(())
}

#[test]
fn switching_folder_to_server_keeps_devices_converged() -> Result<()> {
    let dir = tempfile::tempdir().map_err(io)?;
    let master = SecretString::from("correct horse");
    let folder = dir.path().join("shared");
    std::fs::create_dir_all(&folder).map_err(io)?;
    let (mut a, kit) = Vault::create_for_tests(&dir.path().join("a.rspass"), &master)?;
    a.sync_attach(&folder)?;
    let old = login(a.id(), "before switch", "p0");
    let old_id = old.id;
    a.put(old)?;
    a.sync_now()?;
    let mut b = Vault::join(
        &folder,
        &dir.path().join("b.rspass"),
        &master,
        &kit.secret_key,
    )?;
    let mut c = Vault::join(
        &folder,
        &dir.path().join("c.rspass"),
        &master,
        &kit.secret_key,
    )?;
    a.sync_now()?;
    a.revoke_device(current(&c)?)?;
    a.sync_now()?;
    b.sync_now()?;

    let server = TestServer::start(&dir.path().join("server.db"))?;
    for vault in [&mut a, &mut b] {
        vault.sync_detach()?;
        vault.sync_attach_server(&server.url, None)?;
        vault.sync_now()?;
    }
    let new = login(b.id(), "after switch", "p1");
    let new_id = new.id;
    b.put(new)?;
    b.sync_now()?;
    a.sync_now()?;
    assert_eq!(password(&a.get(new_id)?), Some("p1"));

    // A device joining the server sees items written before the switch.
    let d = Vault::join_server(
        &server.url,
        a.id(),
        &dir.path().join("d.rspass"),
        &master,
        &kit.secret_key,
    )?;
    assert_eq!(password(&d.get(old_id)?), Some("p0"));
    assert_eq!(password(&d.get(new_id)?), Some("p1"));
    // The revoked device cannot follow.
    c.sync_detach()?;
    assert!(c.sync_attach_server(&server.url, None).is_err() || c.sync_now().is_err());
    Ok(())
}

#[test]
fn revoked_device_is_refused_by_the_server() -> Result<()> {
    let (_setup, mut a, mut b) = Setup::two_devices()?;
    a.sync_now()?;
    a.revoke_device(current(&b)?)?;
    a.sync_now()?;
    assert!(matches!(b.sync_now(), Err(Error::Revoked)));
    Ok(())
}

#[test]
fn a_second_folder_requires_detaching_the_first_and_unknown_vault_cannot_be_joined() -> Result<()> {
    let (setup, mut a, _b) = Setup::two_devices()?;
    let folder = setup.path("shared");
    std::fs::create_dir_all(&folder).map_err(io)?;
    a.sync_attach(&folder)?;
    assert!(matches!(
        a.sync_attach(&setup.path("another-folder")),
        Err(Error::AlreadyAttached)
    ));
    assert!(matches!(
        setup.join("c.rspass", VaultId::new_random()),
        Err(Error::FolderVaults(0))
    ));
    a.sync_detach()?;
    assert!(matches!(
        a.sync_attach_server("http://sync.example.org", None),
        Err(Error::Sync(_))
    ));
    Ok(())
}

#[test]
fn sync_without_edits_updates_own_last_seen() -> Result<()> {
    let (_setup, mut a, _b) = Setup::two_devices()?;
    let seen = |v: &Vault| -> Result<Option<Timestamp>> {
        Ok(v.devices()?
            .into_iter()
            .find(|d| d.current)
            .and_then(|d| d.last_seen))
    };
    let before = seen(&a)?.ok_or(Error::Format)?;
    std::thread::sleep(std::time::Duration::from_millis(5));
    assert_eq!(a.sync_now()?.pushed, 0);
    assert!(seen(&a)?.ok_or(Error::Format)? > before);
    Ok(())
}

#[test]
fn rekey_and_sharing_work_through_the_server() -> Result<()> {
    let (setup, mut a, mut b) = Setup::two_devices()?;
    a.put(login(a.id(), "before", "p"))?;
    a.sync_now()?;
    b.sync_now()?;
    let a_path = setup.path("a.rspass");
    drop(a);
    let kit = rs_pass_vault::rekey_account(
        std::slice::from_ref(&a_path),
        &setup.password,
        &setup.secret_key,
    )?
    .kit;
    let mut a = Vault::unlock(&a_path, &setup.password, &kit.secret_key)?;
    a.sync_now()?;
    a.put(login(a.id(), "after", "q"))?;
    a.sync_now()?;
    assert!(matches!(b.sync_now(), Err(Error::Rekeyed)));
    let c = Vault::join_server(
        &setup.server.url,
        a.id(),
        &setup.path("c.rspass"),
        &setup.password,
        &kit.secret_key,
    )?;
    assert_eq!(c.list(rs_pass_vault::Scope::All)?.len(), 2);

    // Share with a second account over the same server.
    let (bob, bob_kit) = Vault::create_for_tests(&setup.path("bob.rspass"), &setup.password)?;
    let bob_kek = Vault::unlock_key(
        &setup.path("bob.rspass"),
        &setup.password,
        &bob_kit.secret_key,
    )?;
    a.share(bob.member_key(), rs_pass_vault::Role::Editor)?;
    a.sync_now()?;
    let mut bobs = bob.join_shared_server(
        &bob_kek,
        &setup.server.url,
        a.id(),
        &setup.path("bobs.rspass"),
    )?;
    assert_eq!(bobs.list(rs_pass_vault::Scope::All)?.len(), 2);
    bobs.put(login(bobs.id(), "from bob", "r"))?;
    bobs.sync_now()?;
    assert!(a.sync_now()?.errors.is_empty());
    assert_eq!(a.list(rs_pass_vault::Scope::All)?.len(), 3);
    a.remove_member(bob.member_key().user_id)?;
    a.sync_now()?;
    assert!(bobs.sync_now().is_err());
    Ok(())
}

#[test]
fn viewer_activity_syncs_through_the_relay_without_item_write_access() -> Result<()> {
    use rs_pass_vault::{ActivityAction, ActivitySource, Role};
    let dir = tempfile::tempdir().map_err(io)?;
    let server = match std::env::var("RS_PASS_TEST_POSTGRES_URL") {
        Ok(database_url) => TestServer::start_url(database_url, "127.0.0.1:0")?,
        Err(_) => TestServer::start(&dir.path().join("server.db"))?,
    };
    let password = SecretString::from("correct horse");
    let (mut owner, _) = Vault::create_for_tests(&dir.path().join("owner.rspass"), &password)?;
    owner.sync_attach_server(&server.url, None)?;
    owner.sync_now()?;
    let (peer, _) = Vault::create_for_tests(&dir.path().join("viewer.rspass"), &password)?;
    let member = peer.member_key();
    owner.share(member.clone(), Role::Viewer)?;
    let item = login(owner.id(), "synthetic login", "synthetic secret");
    let id = item.id;
    owner.put(item)?;
    owner.sync_now()?;
    let mut viewer = peer.join_shared_server(
        peer.kek(),
        &server.url,
        owner.id(),
        &dir.path().join("joined-viewer.rspass"),
    )?;
    let seen = viewer.get(id)?;
    assert!(matches!(
        viewer.put(login(viewer.id(), "forbidden write", "synthetic secret")),
        Err(Error::ReadOnly)
    ));
    viewer.record_activity(ActivityAction::Read, ActivitySource::Cli, seen.id);
    assert!(matches!(viewer.human_activity(), Err(Error::NotOwner)));
    assert_eq!(owner.human_activity()?, []);
    viewer.sync_now()?;
    owner.sync_now()?;
    let rows = owner.human_activity()?;
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].member.as_deref(),
        Some(member.safety_number().as_str())
    );
    assert_eq!(rows[0].device, current(&viewer)?);
    assert_eq!(rows[0].item, id);
    assert_eq!(rows[0].action, ActivityAction::Read);

    viewer.sync_now()?;
    owner.sync_now()?;
    assert_eq!(owner.human_activity()?, rows);
    owner.remove_member(member.user_id)?;
    owner.sync_now()?;
    assert_eq!(owner.human_activity()?, []);
    assert!(viewer.sync_now().is_err());
    Ok(())
}

#[test]
fn network_step_runs_without_the_vault_and_edits_meanwhile_stay_pending() -> Result<()> {
    let (mut setup, mut a, mut b) = Setup::two_devices()?;
    let first = login(a.id(), "in round", "p");
    a.put(first)?;
    let target = a.sync_target()?;
    let join = target.fetch_join()?;
    let round = a.sync_prepare(join.as_ref())?;
    // The vault is free while the round talks to the server.
    a.put(login(a.id(), "during round", "q"))?;
    let fetched = round.exchange()?;
    assert_eq!(a.sync_finish(fetched)?.pushed, 1);
    assert_eq!(a.sync_now()?.pushed, 1);
    assert_eq!(b.sync_now()?.pulled, 2);

    // A dead server fails the network step quickly and leaves the vault untouched.
    let target = a.sync_target()?;
    let dead = TestServer::start(&setup.path("other.db"))?;
    drop(std::mem::replace(&mut setup.server, dead));
    let started = std::time::Instant::now();
    let offline = target.fetch_join().expect_err("relay stopped");
    assert!(!offline.denies_service_access());
    assert!(started.elapsed() < std::time::Duration::from_secs(12));
    Ok(())
}

#[test]
fn service_cache_opens_isolate_sessions_and_preserve_existing_files() -> Result<()> {
    let (setup, mut owner, _) = Setup::two_devices()?;
    let item = login(owner.id(), "db", "test-value");
    let id = item.id;
    owner.put(item)?;
    let token = owner.create_service_account("ci", rs_pass_vault::Role::Viewer)?;
    owner.sync_now()?;
    let account = rs_pass_vault::ServiceAccount::parse(&token)?;
    let root = setup.path("state");
    std::fs::create_dir(&root).map_err(io)?;
    let existing = root.join(format!("{}.rspass", owner.id()));
    std::fs::write(&existing, b"pre-existing data").map_err(io)?;
    let count = || std::fs::read_dir(&root).map(Iterator::count).map_err(io);
    let mut first = account.open(owner.id(), &root)?;
    let second = account.open(owner.id(), &root)?;
    assert_eq!(std::fs::read(&existing).map_err(io)?, b"pre-existing data");
    assert_eq!(count()?, 3);
    drop(second);
    assert_eq!(count()?, 2);
    first.sync_now()?;
    assert_eq!(password(&first.get(id)?), Some("test-value"));
    drop(first);
    assert_eq!(count()?, 1);
    assert_eq!(std::fs::read(existing).map_err(io)?, b"pre-existing data");
    Ok(())
}

#[test]
fn service_account_reads_through_the_server_until_removed() -> Result<()> {
    let (setup, mut a, b) = Setup::two_devices()?;
    let item = login(a.id(), "db", "s3cret");
    let id = item.id;
    a.put(item)?;
    let token = a.create_service_account("ci", rs_pass_vault::Role::Viewer)?;
    a.sync_now()?;
    assert_eq!(a.service_accounts()?.len(), 1);

    let account = rs_pass_vault::ServiceAccount::parse(&token)?;
    assert_eq!(account.vaults(), [a.id()]);
    let state = setup.path("connect-state");
    let mut cache = account.open(a.id(), &state)?;
    assert_eq!(password(&cache.get(id)?), Some("s3cret"));
    assert!(matches!(
        cache.put(login(a.id(), "x", "y")),
        Err(Error::ReadOnly)
    ));
    let debug = format!("{account:?}");
    assert!(!debug.contains("s3cret"));
    assert!(!debug.contains(&setup.server.url));
    assert!(!debug.contains(&a.id().to_string()));

    // New item reaches it on the next sync; removal cuts it off.
    a.put(login(a.id(), "later", "p2"))?;
    a.sync_now()?;
    cache.sync_now()?;
    assert_eq!(cache.list(rs_pass_vault::Scope::All)?.len(), 2);
    let audit = a.audit(rs_pass_model::Timestamp(0), 100)?;
    let by_ci: Vec<_> = audit
        .iter()
        .filter(|r| r.reader == rs_pass_vault::Reader::Service("ci".to_owned()))
        .collect();
    assert!(!by_ci.is_empty(), "{audit:?}");
    assert!(
        by_ci
            .iter()
            .flat_map(|r| &r.items)
            .any(|(i, t)| *i == id && t.as_deref() == Some("db"))
    );
    assert!(
        b.audit(rs_pass_model::Timestamp(0), 10).is_ok(),
        "creator's other device is owner too"
    );
    let sa_user = account.member_key()?.user_id;
    a.remove_member(sa_user)?;
    a.sync_now()?;
    assert!(cache.sync_now().is_err());
    assert!(account.open(a.id(), &state).is_err());
    Ok(())
}

#[test]
fn service_account_refuses_a_vault_whose_anchor_the_token_does_not_pin() -> Result<()> {
    let (setup, mut a, _b) = Setup::two_devices()?;
    let token = a.create_service_account("ci", rs_pass_vault::Role::Viewer)?;
    a.sync_now()?;
    let account = rs_pass_vault::ServiceAccount::parse(&token)?;
    // A second vault lists the account, but this token was never updated for it: whatever
    // join file the server hands out for it is not trusted.
    let (mut other, _) = Vault::create_for_tests(&setup.path("other.rspass"), &setup.password)?;
    other.sync_attach_server(&setup.server.url, None)?;
    other.share(account.member_key()?, rs_pass_vault::Role::Viewer)?;
    other.sync_now()?;
    assert!(matches!(
        account.open(other.id(), &setup.path("s")),
        Err(Error::FolderMismatch)
    ));
    let token = rs_pass_vault::ServiceAccount::parse(&token)?.with_vault(&other)?;
    let pinned = rs_pass_vault::ServiceAccount::parse(&token)?;
    assert!(pinned.open(other.id(), &setup.path("s2")).is_ok());
    Ok(())
}

#[test]
fn service_account_added_to_another_vault_is_listed_there_by_name() -> Result<()> {
    let (setup, mut a, _b) = Setup::two_devices()?;
    let token = a.create_service_account("ci", rs_pass_vault::Role::Viewer)?;
    let account = rs_pass_vault::ServiceAccount::parse(&token)?;
    assert_eq!(account.name().as_deref(), Some("ci"));
    let (mut other, _) = Vault::create_for_tests(&setup.path("other.rspass"), &setup.password)?;
    let role = rs_pass_vault::Role::Viewer;
    let try_add = |other: &mut Vault| {
        other.add_service_account(
            rs_pass_vault::ServiceAccount::parse(&token)?,
            "deploy",
            role,
        )
    };
    let members = other.members()?.len();
    let epoch = other.key_epoch();
    assert!(matches!(try_add(&mut other), Err(Error::NotAttached)));
    let wrong_relay = TestServer::start(&setup.path("other.db"))?;
    other.sync_attach_server(&wrong_relay.url, None)?;
    assert!(matches!(try_add(&mut other), Err(Error::AlreadyAttached)));
    assert_eq!(other.members()?.len(), members);
    assert_eq!(other.key_epoch(), epoch);
    assert_eq!(other.service_accounts()?.len(), 0);
    other.sync_detach()?;
    other.sync_attach_server(&format!("{}/", setup.server.url), None)?;
    let token = other.add_service_account(account, "deploy", rs_pass_vault::Role::Viewer)?;
    other.sync_now()?;
    let names: Vec<_> = other
        .service_accounts()?
        .into_iter()
        .map(|(_, n)| n)
        .collect();
    assert_eq!(names, ["deploy"]);
    let updated = rs_pass_vault::ServiceAccount::parse(&token)?;
    assert!(updated.open(other.id(), &setup.path("s")).is_ok());
    Ok(())
}

#[test]
fn rekey_with_an_unreachable_server_leaves_that_vault_on_the_old_key() -> Result<()> {
    let (mut setup, a, _b) = Setup::two_devices()?;
    let a_path = setup.path("a.rspass");
    let a_id = a.id();
    // A second vault of the account without a transport: always announceable.
    let local = a.create_vault(a.kek(), &setup.path("vaults"), "Local")?;
    let local_path = rs_pass_vault::vault_path_in(&setup.path("vaults"), local.id());
    drop((a, local));
    // The server is gone while rekeying.
    let gone = TestServer::start(&setup.path("other.db"))?;
    drop(std::mem::replace(&mut setup.server, gone));

    let only_server = rs_pass_vault::rekey_account(
        std::slice::from_ref(&a_path),
        &setup.password,
        &setup.secret_key,
    );
    assert!(only_server.is_err(), "nothing announced: nothing changes");
    let still = Vault::unlock(&a_path, &setup.password, &setup.secret_key)?;
    assert_eq!(
        still.members()?.len(),
        1,
        "withdrawn succession not left behind"
    );
    drop(still);

    let both = rs_pass_vault::rekey_account(
        &[a_path.clone(), local_path.clone()],
        &setup.password,
        &setup.secret_key,
    )?;
    assert_eq!(both.not_rekeyed.len(), 1);
    assert_eq!(both.not_rekeyed.first().map(|n| &n.path), Some(&a_path));
    assert!(Vault::unlock(&local_path, &setup.password, &both.kit.secret_key).is_ok());
    let old = Vault::unlock(&a_path, &setup.password, &setup.secret_key)?;
    assert_eq!(old.id(), a_id, "left on the old key, still opens");
    Ok(())
}

#[test]
fn owner_deletes_the_vault_from_the_server() -> Result<()> {
    let (setup, mut a, mut b) = Setup::two_devices()?;
    a.put(login(a.id(), "kept", "p"))?;
    a.sync_now()?;
    b.sync_now()?;
    a.delete_from_server()?;
    assert!(a.sync_server()?.is_none(), "detached");
    assert!(b.sync_now().is_err(), "nothing left to sync with");
    assert_eq!(
        b.list(rs_pass_vault::Scope::All)?.len(),
        1,
        "local copy stays"
    );
    // The id can be stored again from scratch.
    a.sync_attach_server(&setup.server.url, None)?;
    a.sync_now()?;
    Ok(())
}

#[test]
fn restored_backup_takes_later_own_records_back_from_the_server() -> Result<()> {
    let (setup, mut a, mut b) = Setup::two_devices()?;
    let path = setup.path("a.rspass");
    let copy = setup.path("backup.rspass");
    a.put(login(a.id(), "before", "p"))?;
    a.sync_now()?;
    rs_pass_vault::backup(&path, &copy)?;
    a.put(login(a.id(), "after", "p"))?;
    a.sync_now()?;
    drop(a);
    rs_pass_vault::restore(&copy, &path)?;
    let mut a = Vault::unlock(&path, &setup.password, &setup.secret_key)?;
    let offline = login(a.id(), "created offline after restore", "p");
    let pending = offline.id;
    a.put(offline)?;
    let report = a.sync_now()?;
    assert_eq!(report.pushed, 1, "only the unpublished edit needs sending");
    b.sync_now()?;
    assert_eq!(b.get(pending)?.title, "created offline after restore");
    assert_eq!(a.sync_now()?.pushed, 0);
    let titles: Vec<_> = a
        .list(rs_pass_vault::Scope::All)?
        .into_iter()
        .map(|t| t.title)
        .collect();
    assert!(titles.contains(&"after".to_owned()), "{titles:?}");
    Ok(())
}

#[test]
fn folder_and_server_exchange_original_histories_and_offline_changes() -> Result<()> {
    let (setup, mut bridge, mut remote) = Setup::two_devices()?;
    let initial = login(bridge.id(), "relay only", "private");
    let first = initial.id;
    remote.put(initial)?;
    remote.sync_now()?;
    bridge.sync_now()?;
    let folder = setup.path("folder");
    std::fs::create_dir(&folder).map_err(io)?;
    bridge.sync_attach(&folder)?;
    let round = bridge.sync_now()?;
    assert!(
        round.transport_errors.is_empty() && round.errors.is_empty(),
        "{round:?}"
    );
    let mut nearby = Vault::join(
        &folder,
        &setup.path("nearby.rspass"),
        &setup.password,
        &setup.secret_key,
    )?;
    assert_eq!(nearby.get(first)?.title, "relay only");

    let change = login(nearby.id(), "folder only", "another");
    let second = change.id;
    nearby.put(change)?;
    nearby.sync_now()?;
    bridge.sync_now()?;
    remote.sync_now()?;
    assert_eq!(remote.get(second)?.title, "folder only");
    let author = current(&nearby)?;
    let file = folder
        .join(bridge.id().to_string())
        .join("devices")
        .join(format!("{author}.log"));
    let signed = std::fs::read(&file).map_err(io)?;
    let db = rusqlite::Connection::open(setup.database())?;
    let mut stmt =
        db.prepare("SELECT frame FROM frames WHERE vault_id=?1 AND device_id=?2 ORDER BY seq")?;
    let relayed = stmt
        .query_map(
            rusqlite::params![bridge.id().as_bytes(), author.as_bytes()],
            |r| r.get::<_, Vec<u8>>(0),
        )?
        .collect::<std::result::Result<Vec<_>, _>>()?
        .concat();
    assert_eq!(&signed[rs_pass_sync_proto::log_header().len()..], relayed);
    assert_eq!(bridge.sync_now()?.pushed, 0);
    Ok(())
}

#[test]
fn disconnected_relay_catches_up_with_folder_purge_and_can_be_removed_alone() -> Result<()> {
    let (mut setup, mut bridge, mut remote) = Setup::two_devices()?;
    let folder = setup.path("folder");
    std::fs::create_dir(&folder).map_err(io)?;
    let item = login(bridge.id(), "will be purged", "secret");
    let id = item.id;
    bridge.put(item)?;
    bridge.sync_attach(&folder)?;
    bridge.sync_now()?;
    remote.sync_now()?;
    let mut nearby = Vault::join(
        &folder,
        &setup.path("folder-device"),
        &setup.password,
        &setup.secret_key,
    )?;
    let addr = setup.server.addr.to_string();
    let placeholder = TestServer::start(&setup.path("placeholder.db"))?;
    drop(std::mem::replace(&mut setup.server, placeholder));
    nearby.trash(id)?;
    nearby.purge(id)?;
    nearby.sync_now()?;
    let report = bridge.sync_now()?;
    assert!(matches!(
        report.transport_errors.as_slice(),
        [("server", _)]
    ));
    assert!(bridge.get(id).is_err());
    setup.server = TestServer::start_at(&setup.database(), &addr)?;
    let report = bridge.sync_now()?;
    assert!(
        report.transport_errors.is_empty() && report.errors.is_empty(),
        "{report:?}"
    );
    remote.sync_now()?;
    assert!(remote.get(id).is_err());

    bridge.sync_detach_method(rs_pass_vault::SyncMethod::Server)?;
    assert_eq!(bridge.sync_folder()?.as_ref(), Some(&folder));
    assert!(bridge.sync_server()?.is_none());
    let local = login(bridge.id(), "after disconnect", "secret");
    let second = local.id;
    bridge.put(local)?;
    assert_eq!(bridge.sync_now()?.pushed, 1);
    nearby.sync_now()?;
    assert_eq!(nearby.get(second)?.title, "after disconnect");
    assert_eq!(remote.sync_now()?.pulled, 0);
    Ok(())
}

#[test]
fn restored_bridge_recovers_the_newest_own_chain_before_signing_offline_edits() -> Result<()> {
    let (mut setup, mut bridge, mut remote) = Setup::two_devices()?;
    let folder = setup.path("folder");
    std::fs::create_dir(&folder).map_err(io)?;
    bridge.sync_attach(&folder)?;
    bridge.sync_now()?;
    let local = setup.path("a.rspass");
    let backup = setup.path("copy.rspass");
    rs_pass_vault::backup(&local, &backup)?;

    // The server alone receives the next edit; the folder still has the backup's head.
    let join = folder.join(bridge.id().to_string()).join("vault.join");
    let old_join = std::fs::read(&join).map_err(io)?;
    std::fs::remove_file(&join).map_err(io)?;
    let after = login(bridge.id(), "only on relay", "other secret");
    let relay_item = after.id;
    bridge.put(after)?;
    assert_eq!(bridge.sync_now()?.transport_errors.len(), 1);
    std::fs::write(&join, old_join).map_err(io)?;
    let addr = setup.server.addr.to_string();
    let placeholder = TestServer::start(&setup.path("placeholder.db"))?;
    drop(std::mem::replace(&mut setup.server, placeholder));
    drop(bridge);
    rs_pass_vault::restore(&backup, &local)?;
    let mut restored = Vault::unlock(&local, &setup.password, &setup.secret_key)?;
    let item = login(restored.id(), "pending after backup", "new");
    let pending = item.id;
    restored.put(item)?;
    assert_eq!(restored.sync_now()?.transport_errors.len(), 1);
    assert!(restored.sync_recovering()?);
    let who = current(&restored)?;
    let log = folder
        .join(restored.id().to_string())
        .join("devices")
        .join(format!("{who}.log"));
    let prefix = std::fs::read(&log).map_err(io)?;

    setup.server = TestServer::start_at(&setup.database(), &addr)?;
    let round = restored.sync_now()?;
    assert!(
        round.transport_errors.is_empty() && round.errors.is_empty(),
        "{round:?}"
    );
    assert!(!restored.sync_recovering()?);
    assert_eq!(restored.get(relay_item)?.title, "only on relay");
    assert!(std::fs::read(&log).map_err(io)?.starts_with(&prefix));
    remote.sync_now()?;
    assert_eq!(remote.get(pending)?.title, "pending after backup");
    let nearby = Vault::join(
        &folder,
        &setup.path("nearby"),
        &setup.password,
        &setup.secret_key,
    )?;
    assert_eq!(nearby.get(relay_item)?.title, "only on relay");
    assert_eq!(nearby.get(pending)?.title, "pending after backup");
    Ok(())
}

#[test]
fn rotating_the_account_key_keeps_both_destinations_joinable() -> Result<()> {
    let (setup, mut bridge, _) = Setup::two_devices()?;
    let folder = setup.path("folder");
    std::fs::create_dir(&folder).map_err(io)?;
    bridge.sync_attach(&folder)?;
    bridge.put(login(bridge.id(), "old history", "p"))?;
    bridge.sync_now()?;
    let id = bridge.id();
    drop(bridge);
    let path = setup.path("a.rspass");
    let replacement = rs_pass_vault::rekey_account(
        std::slice::from_ref(&path),
        &setup.password,
        &setup.secret_key,
    )?;
    let key = &replacement.kit.secret_key;
    let mut bridge = Vault::unlock(&path, &setup.password, key)?;
    let item = login(id, "new account key", "r");
    let added = item.id;
    bridge.put(item)?;
    let report = bridge.sync_now()?;
    assert!(
        report.transport_errors.is_empty() && report.errors.is_empty(),
        "{report:?}"
    );
    let folder_peer = Vault::join(&folder, &setup.path("new-folder"), &setup.password, key)?;
    let server_peer = Vault::join_server(
        &setup.server.url,
        id,
        &setup.path("new-server"),
        &setup.password,
        key,
    )?;
    for peer in [folder_peer, server_peer] {
        assert_eq!(peer.get(added)?.title, "new account key");
        assert_eq!(peer.list(rs_pass_vault::Scope::All)?.len(), 2);
    }
    Ok(())
}

#[test]
fn viewer_keeps_merges_and_unpublished_edits_while_pulling() -> Result<()> {
    use rs_pass_vault::Role;
    let (setup, mut owner, mut writer) = Setup::two_devices()?;
    let (peer, _) = Vault::create_for_tests(&setup.path("peer.rspass"), &setup.password)?;
    let member = peer.member_key();
    owner.share(member.clone(), Role::Editor)?;
    let base = login(owner.id(), "base", "synthetic");
    let id = base.id;
    owner.put(base)?;
    owner.sync_now()?;
    writer.sync_now()?;
    let path = setup.path("viewer.rspass");
    let mut viewer = peer.join_shared_server(peer.kek(), &setup.server.url, owner.id(), &path)?;
    owner.sync_now()?;
    let draft = login(owner.id(), "offline draft", "local");
    let draft_id = draft.id;
    viewer.put(draft)?;
    owner.set_member_role(member.user_id, Role::Viewer)?;
    let mut first = owner.get(id)?;
    first.title = "renamed".into();
    owner.put(first)?;
    let mut second = writer.get(id)?;
    second.notes = Some(SecretText::from("edited".to_owned()));
    writer.put(second)?;
    owner.sync_now()?;
    writer.sync_now()?;
    let report = viewer.sync_now()?;
    assert_eq!(report.pushed, 0);
    assert_eq!(report.merged, 1);
    assert_eq!(viewer.get(id)?.title, "renamed");
    drop(viewer);
    let mut viewer = Vault::unlock_with_key(&path, peer.kek())?;
    let merged = viewer.get(id)?;
    assert_eq!(merged.title, "renamed");
    assert_eq!(
        merged.notes.as_ref().map(SecretText::expose),
        Some("edited")
    );
    let later = login(owner.id(), "later", "synthetic");
    let later_id = later.id;
    owner.put(later)?;
    owner.sync_now()?;
    for _ in 0..2 {
        assert_eq!(viewer.sync_now()?.pushed, 0);
        assert_eq!(viewer.get(later_id)?.title, "later");
        assert_eq!(viewer.get(draft_id)?.title, "offline draft");
    }
    roles::verify_leave(&mut viewer, &mut owner, draft_id)
}
