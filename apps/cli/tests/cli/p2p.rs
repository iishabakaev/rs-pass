//! `rs-pass sync attach --p2p`, `sync p2p pair` / `join` between two processes on localhost.

use std::time::Duration;

use crate::{PASSWORD, Vault};
use process::Running;

mod member;
mod process;

#[test]
fn pair_a_new_device_and_sync_directly() {
    pair_devices(false);
}

#[test]
fn one_typed_offer_joins_and_syncs_the_accounts_direct_vaults() {
    pair_devices(true);
}

fn pair_devices(all: bool) {
    let a = Vault::init();
    a.out(&["add", "login", "--title", "Mail"], &["pw-1"]);
    a.cmd(&["sync", "attach", "--p2p"], &[]).assert().success();

    let mut args = vec!["sync", "p2p", "pair", "--serve", "60"];
    let other = all.then(|| {
        args.extend(["--all", "--typed", "--show-contact"]);
        let created = a
            .cmd(&["vault", "create", "--name", "Work"], &[])
            .env("RS_PASS_DATA_DIR", a.dir.path())
            .assert()
            .success();
        let id = std::str::from_utf8(&created.get_output().stdout)
            .expect("UTF-8")
            .trim()
            .parse()
            .expect("id");
        let work = Vault {
            path: rs_pass_vault::vault_path_in(a.dir.path(), id),
            dir: tempfile::tempdir().expect("work"),
            secret_key: a.secret_key.clone(),
        };
        work.out(&["sync", "attach", "--p2p"], &[]);
        work.out(&["add", "login", "--title", "Work mail"], &["pw-2"]);
        id
    });
    // Keep the offering node available for the first pull and reap it after verification.
    let mut offerer = Running::spawn(&a, &args);
    offerer.credentials(&a);
    let (offer, contact) = if all {
        let offer = offerer.stdout.line();
        assert_eq!(offer.len(), 19);
        let line = offerer.stderr.prefixed("public peer contact: rspeer1-");
        let contact = line
            .strip_prefix("public peer contact: ")
            .expect("public peer contact")
            .to_owned();
        (offer, Some(contact))
    } else {
        (offerer.stdout.prefixed("rspair1-"), None)
    };

    let dir = tempfile::tempdir().expect("new device data");
    let b = Vault {
        path: dir.path().join("b.rspass"),
        dir,
        secret_key: a.secret_key.clone(),
    };
    let mut args = vec!["sync", "p2p", "join"];
    if let Some(contact) = &contact {
        args.extend(["--peer", contact.as_str()]);
    }
    let mut joiner = Running::spawn(&b, &args);
    joiner.send(&offer);
    let code = joiner.stderr.prefixed("code: ");
    let code = code.split_whitespace().nth(1).expect("pairing code");
    offerer.send(code);
    joiner.send(&format!("{code}\n{PASSWORD}"));
    assert!(joiner.finish().success(), "{}", joiner.stderr.text);
    offerer.stderr.prefixed("paired; serving");

    b.cmd(&["list"], &[])
        .env("RS_PASS_DATA_DIR", b.dir.path())
        .timeout(Duration::from_secs(10))
        .assert()
        .success()
        .stdout(predicates::str::contains("Mail"));
    if let Some(id) = other {
        let work = Vault {
            path: rs_pass_vault::vault_path_in(b.dir.path(), id),
            ..b
        };
        assert!(work.out(&["list"], &[]).contains("Work mail"));
    }
}

#[test]
fn a_p2p_round_that_reaches_no_peer_keeps_expired_trash() {
    let a = Vault::init();
    a.cmd(&["sync", "attach", "--p2p"], &[]).assert().success();
    crate::cli::flow::import_trashed(&a, &[("Expired", 31)], false);
    let sync = a.cmd(&["sync"], &[]).assert().success();
    let stderr = String::from_utf8_lossy(&sync.get_output().stderr).into_owned();
    assert!(!stderr.contains("purged"), "{stderr}");
    assert!(a.out(&["list", "--trash"], &[]).contains("Expired"));
}
