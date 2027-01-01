//! A completed local write can have an incomplete sync report.
use std::path::Path;
use std::process::Output;

use rs_pass_crypto::SecretKey;
use rs_pass_model::{Hlc, UrlRule};
use rs_pass_vault::{
    P2pSettings, SyncMethod, Vault, VaultSource, backup, before_restore, new_login,
};
use secrecy::SecretString;

use crate::{PASSWORD, Vault as Cli};

type Test = Result<(), Box<dyn std::error::Error>>;

fn password() -> SecretString {
    SecretString::from(PASSWORD)
}

fn unlock(cli: &Cli) -> rs_pass_vault::Result<Vault> {
    Vault::unlock(
        &cli.path,
        &password(),
        &SecretKey::parse(&cli.secret_key).unwrap(),
    )
}

fn arg(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn restore(cli: &Cli, copy: &Path) -> Output {
    cli.cmd(&["backup", "restore", arg(copy), "--yes"], &[])
        .output()
        .unwrap()
}

fn diagnostic(out: &Output) -> &str {
    std::str::from_utf8(&out.stderr).unwrap()
}

fn pair(cli: &Cli, folder: &Path) -> rs_pass_vault::Result<(Vault, Vault)> {
    let mut a = unlock(cli)?;
    a.put(
        new_login(
            "https://example.test",
            "login",
            "sample",
            Some("base"),
            UrlRule::Domain,
        )
        .unwrap(),
    )?;
    a.sync_attach(folder)?;
    a.sync_now()?;
    let b = Vault::join(
        folder,
        &cli.dir.path().join("peer"),
        &password(),
        &SecretKey::parse(&cli.secret_key).unwrap(),
    )?;
    Ok((a, b))
}

#[test]
fn sync_conflict_identifier_restores_the_displaced_revision() -> Test {
    for tie in [true, false] {
        let cli = Cli::init();
        let (mut a, mut b) = pair(&cli, &cli.dir.path().join("sync"))?;
        let id = a.list(rs_pass_vault::Scope::All)?[0].id;
        let clock = Hlc::new(8_000_000_000_000, 0);
        a.set_sync_clock_for_tests(clock);
        b.set_sync_clock_for_tests(if tie {
            clock
        } else {
            Hlc::new(8_000_000_000_001, 0)
        });
        let mut item = a.get(id)?;
        item.title = "left".into();
        a.put(item.clone())?;
        item.title = "right".into();
        b.put(item)?;
        let left = a.current_revision(id)?;
        let right = b.current_revision(id)?;
        assert_eq!(left.hlc == right.hlc, tie);
        let loser = if (left.hlc, left.device) < (right.hlc, right.device) {
            left
        } else {
            right
        };
        b.sync_now()?;
        drop(a);
        let report = cli.out(&["sync"], &[]);
        let token = report
            .lines()
            .find_map(|line| line.split_once("history at ").map(|(_, token)| token))
            .expect("restore hint");
        assert_eq!(token.contains('@'), tie);
        let listed = cli.out(&["history", &id.to_string(), "--json"], &[]);
        assert!(listed.contains(&format!("\"{token}\"")));
        cli.out(&["history", "restore", &id.to_string(), token], &[]);
        assert_eq!(unlock(&cli)?.get(id)?.title, loser.item.title);
    }
    Ok(())
}

#[test]
fn restore_does_not_claim_an_unrelated_archive() -> Test {
    let cli = Cli::init();
    let copy = cli.dir.path().join("backup");
    backup(&cli.path, &copy)?;
    std::fs::remove_file(&cli.path)?;
    let old = before_restore(&cli.path);
    std::fs::write(&old, b"earlier archive")?;
    let out = restore(&cli, &copy);
    assert!(out.status.success());
    assert!(!diagnostic(&out).contains(arg(&old)));
    assert!(diagnostic(&out).contains("no sync methods"));
    assert_eq!(std::fs::read(old)?, b"earlier archive");
    Ok(())
}

#[test]
fn restore_keeps_the_file_and_names_both_failed_sources_until_retry() -> Test {
    let cli = Cli::init();
    let path = |name| cli.dir.path().join(name);
    let rt = tokio::runtime::Runtime::new()?;
    let config = || rs_pass_server::Config {
        database_url: arg(&path("relay.db")).to_owned(),
        ..rs_pass_server::Config::default()
    };
    let listener = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))?;
    let addr = listener.local_addr()?;
    let rt = &rt;
    let serve = |listener| {
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let task = rt.spawn(rs_pass_server::serve_until(
            listener,
            config(),
            async move {
                let _ = stopped.await;
            },
        ));
        move || {
            stop.send(()).unwrap();
            rt.block_on(task).unwrap().unwrap();
        }
    };
    let shutdown = serve(listener);
    let mut a = unlock(&cli)?;
    a.sync_attach(&path("sync"))?;
    a.sync_now()?;
    a.sync_attach_server(&format!("http://{addr}"), None)?;
    a.sync_now()?;
    let copy = path("backup");
    backup(&cli.path, &copy)?;
    a.put(
        new_login(
            "https://example.test",
            "login",
            "sample",
            Some("published"),
            UrlRule::Domain,
        )
        .unwrap(),
    )?;
    a.sync_now()?;
    a.put(
        new_login(
            "https://example.test",
            "login",
            "sample",
            Some("unpublished"),
            UrlRule::Domain,
        )
        .unwrap(),
    )?;
    drop(a);
    shutdown();
    std::fs::rename(path("sync"), path("offline"))?;
    std::fs::write(path("sync"), b"unavailable")?;
    let out = restore(&cli, &copy);
    let message = diagnostic(&out);
    for phrase in [
        "restored locally",
        ".before-restore",
        "folder did not sync",
        "server did not sync",
        "pending",
        "rs-pass sync",
    ] {
        assert!(message.contains(phrase), "{message}");
    }
    assert!(!out.status.success());
    assert_eq!(
        unlock(&cli)?.restore_pending()?,
        [SyncMethod::Folder, SyncMethod::Server]
    );
    std::fs::remove_file(path("sync"))?;
    std::fs::rename(path("offline"), path("sync"))?;
    let shutdown = serve(rt.block_on(tokio::net::TcpListener::bind(addr))?);
    cli.out(&["sync"], &[]);
    assert!(cli.out(&["sync"], &[]).starts_with("pushed 0 pulled 0"));
    shutdown();
    let restored = unlock(&cli)?;
    assert!(!restored.sync_recovering()?);
    let items = restored.list(rs_pass_vault::Scope::All)?;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].title, "published");
    let kept = Vault::unlock_with_key(&before_restore(&cli.path), restored.kek())?;
    assert_eq!(kept.list(rs_pass_vault::Scope::All)?.len(), 2);
    Ok(())
}

#[test]
fn a_single_offline_folder_keeps_the_replacement_and_replays_a_published_purge() -> Test {
    let cli = Cli::init();
    let path = |name| cli.dir.path().join(name);
    let folder = path("sync");
    let (a, mut b) = pair(&cli, &folder)?;
    let id = a.list(rs_pass_vault::Scope::All)?[0].id;
    let copy = path("backup");
    backup(&cli.path, &copy)?;
    b.trash(id)?;
    b.purge(id)?;
    b.sync_now()?;
    drop((a, b));
    std::fs::rename(&folder, path("offline"))?;
    std::fs::write(&folder, b"unavailable")?;
    let out = restore(&cli, &copy);
    let message = diagnostic(&out);
    assert!(!out.status.success());
    for phrase in [
        "restored locally",
        ".before-restore",
        "folder did not sync",
        "pending",
        "rs-pass sync",
    ] {
        assert!(message.contains(phrase), "{message}");
    }
    assert!(unlock(&cli)?.get(id).is_ok());
    std::fs::remove_file(&folder)?;
    std::fs::rename(path("offline"), &folder)?;
    let retry = cli.cmd(&["sync"], &[]).output()?;
    assert!(retry.status.success() && diagnostic(&retry).contains("own history checked"));
    let restored = unlock(&cli)?;
    assert_eq!(
        restored.list(rs_pass_vault::Scope::All)?,
        [] as [rs_pass_model::IndexTier; 0]
    );
    assert!(matches!(
        restored.history(id),
        Err(rs_pass_vault::Error::NotFound(_))
    ));
    Ok(())
}

#[test]
fn partial_log_is_reported_by_restore_and_join_and_recovers_once() -> Test {
    let cli = Cli::init();
    let path = |name| cli.dir.path().join(name);
    let folder = path("sync");
    let (a, mut b) = pair(&cli, &folder)?;
    let copy = path("backup");
    backup(&cli.path, &copy)?;
    let id = a.id();
    let device = b.devices()?.into_iter().find(|d| d.current).unwrap().id;
    b.put(
        new_login(
            "https://example.test",
            "login",
            "sample",
            Some("later"),
            UrlRule::Domain,
        )
        .unwrap(),
    )?;
    b.sync_now()?;
    drop((a, b));
    let log = folder
        .join(id.to_string())
        .join("devices")
        .join(format!("{device}.log"));
    std::fs::rename(&log, path("offline"))?;
    std::fs::create_dir(&log)?;
    let out = restore(&cli, &copy);
    let message = diagnostic(&out);
    assert!(
        message.contains("restored locally") && message.contains("own history checked"),
        "{message}"
    );
    assert!(
        message.contains(&device.to_string()) && message.contains("rs-pass sync"),
        "{message}"
    );
    assert!(!out.status.success());
    assert!(!unlock(&cli)?.sync_recovering()?);
    let joined = Cli {
        dir: tempfile::tempdir()?,
        path: path("joined"),
        secret_key: cli.secret_key.clone(),
    };
    let out = joined.cmd(&["sync", "join", arg(&folder)], &[]).output()?;
    let message = diagnostic(&out);
    assert!(
        !out.status.success()
            && joined.path.exists()
            && message.contains(&device.to_string())
            && message.contains("rs-pass sync"),
        "{message}"
    );
    std::fs::remove_dir(&log)?;
    std::fs::rename(path("offline"), &log)?;
    for v in [&cli, &joined] {
        v.out(&["sync"], &[]);
        assert!(v.out(&["sync"], &[]).starts_with("pushed 0 pulled 0"));
        assert_eq!(unlock(v)?.list(rs_pass_vault::Scope::All)?.len(), 2);
    }
    Ok(())
}

#[test]
fn invited_member_keeps_a_partial_join_and_retries_the_refused_log() -> Test {
    let owner = Cli::init();
    let member = Cli::init();
    let folder = owner.dir.path().join("sync");
    let mut a = unlock(&owner)?;
    let b = unlock(&member)?;
    a.share(b.member_key(), rs_pass_vault::Role::Editor)?;
    a.put(
        new_login(
            "https://example.test",
            "login",
            "sample",
            Some("invitation"),
            UrlRule::Domain,
        )
        .unwrap(),
    )?;
    a.sync_attach(&folder)?;
    a.sync_now()?;
    let id = a.id();
    let device = a.devices()?.into_iter().find(|d| d.current).unwrap().id;
    let log = folder
        .join(id.to_string())
        .join("devices")
        .join(format!("{device}.log"));
    let saved = owner.dir.path().join("offline");
    std::fs::rename(&log, &saved)?;
    std::fs::create_dir(&log)?;
    let output = member
        .cmd(&["vault", "join", arg(&folder)], &[])
        .env("RS_PASS_DATA_DIR", member.dir.path())
        .output()?;
    let message = diagnostic(&output);
    assert!(
        !output.status.success()
            && message.contains(&device.to_string())
            && message.contains("rs-pass sync"),
        "{message}"
    );
    let joined = Cli {
        dir: tempfile::tempdir()?,
        path: rs_pass_vault::vault_path_in(member.dir.path(), id),
        secret_key: member.secret_key.clone(),
    };
    assert!(joined.path.exists());
    std::fs::remove_dir(&log)?;
    std::fs::rename(saved, &log)?;
    joined.out(&["sync"], &[]);
    assert!(joined.out(&["sync"], &[]).starts_with("pushed 0 pulled 0"));
    assert_eq!(unlock(&joined)?.list(rs_pass_vault::Scope::All)?.len(), 1);
    Ok(())
}

#[test]
fn direct_waits_for_a_peer_then_recovers() -> Test {
    let cli = Cli::init();
    let path = |name| cli.dir.path().join(name);
    let (mut a, mut b) = pair(&cli, &path("sync"))?;
    a.sync_now()?;
    for v in [&mut a, &mut b] {
        v.sync_attach_p2p(&P2pSettings::default())?;
        v.sync_detach_method(SyncMethod::Folder)?;
    }
    let source = VaultSource::new();
    let node = b.start_p2p_node(&source)?;
    a.add_p2p_peer(node.addr())?;
    a.sync_now()?;
    let copy = path("backup");
    backup(&cli.path, &copy)?;
    b.put(
        new_login(
            "https://example.test",
            "login",
            "sample",
            Some("peer change"),
            UrlRule::Domain,
        )
        .unwrap(),
    )?;
    b.sync_with_node(&node)?;
    node.shutdown();
    drop(a);
    let out = restore(&cli, &copy);
    let message = diagnostic(&out);
    assert!(
        message.contains("restored locally")
            && message.contains("Direct")
            && message.contains("pending")
            && message.contains("rs-pass sync"),
        "{message}"
    );
    assert!(!out.status.success());
    assert!(!message.contains("lost"));
    assert_eq!(unlock(&cli)?.restore_pending()?, [SyncMethod::Direct]);
    let node = b.start_p2p_node(&source)?;
    unlock(&cli)?.add_p2p_peer(node.addr())?;
    cli.out(&["sync"], &[]);
    assert!(cli.out(&["sync"], &[]).starts_with("pushed 0 pulled 0"));
    node.shutdown();
    let a = unlock(&cli)?;
    assert!(!a.sync_recovering()?);
    assert_eq!(a.list(rs_pass_vault::Scope::All)?.len(), 2);
    Ok(())
}
