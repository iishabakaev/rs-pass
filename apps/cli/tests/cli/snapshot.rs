//! Owner and recipient run the public CLI against a private loopback relay.

use predicates::prelude::*;

use super::sync::spawn_server;
use crate::Vault;

#[test]
fn one_off_snapshot_requires_passphrase_and_only_delivers_once() {
    let owner = Vault::init();
    let recipient = Vault::init();
    let database = owner.dir.path().join("share.db");
    let server = spawn_server(&database);
    owner.out(
        &["add", "login", "--title", "Snapshot mail"],
        &["synthetic-before"],
    );
    owner.out(&["sync", "attach", "--server", &server], &[]);
    let passphrase = "synthetic-separate-coral-watch";
    let issued = owner.out(
        &["share", "create", "Snapshot mail", "--passphrase"],
        &[passphrase],
    );
    let link = issued.trim();
    assert!(link.starts_with(&format!("{server}/share/#rs-share1/")));
    assert!(!link.contains(passphrase));
    owner.out(&["edit", "Snapshot mail", "--title", "Updated mail"], &[]);

    recipient
        .cmd(&["share", "open"], &[link, "wrong passphrase"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("CLI-VAULT-VAULT-SHAREUNAVAILABLE"));
    assert!(owner.out(&["share", "list"], &[]).contains("openings=1"));
    assert!(
        recipient
            .out(&["share", "open"], &[link, passphrase])
            .contains("Saved 1")
    );
    assert!(
        recipient
            .out(&["get", "Snapshot mail", "--field", "password"], &[])
            .contains("synthetic-before")
    );
    recipient
        .cmd(&["share", "open"], &[link, passphrase])
        .assert()
        .failure()
        .stderr(predicate::str::contains("CLI-VAULT-VAULT-SHAREUNAVAILABLE"));
    assert!(owner.out(&["share", "list"], &[]).contains("openings=0"));
    assert!(!recipient.out(&["sync", "status"], &[]).contains(&server));
}

#[test]
fn emergency_snapshot_is_bound_to_contact_and_owner_can_cancel_pending_request() {
    let owner = Vault::init();
    let contact = Vault::init();
    let stranger = Vault::init();
    let database = owner.dir.path().join("emergency.db");
    let server = spawn_server(&database);
    owner.out(
        &["add", "login", "--title", "Emergency mail"],
        &["synthetic-emergency"],
    );
    owner.out(&["sync", "attach", "--server", &server], &[]);
    let output = contact
        .cmd(&["account", "key"], &[])
        .assert()
        .success()
        .get_output()
        .clone();
    let key = std::str::from_utf8(&output.stdout)
        .expect("public key")
        .trim();
    let stderr = std::str::from_utf8(&output.stderr).expect("safety number");
    let number = stderr
        .lines()
        .find_map(|line| line.strip_prefix("safety number: "))
        .expect("safety number");
    let issued = owner.out(
        &[
            "share",
            "emergency",
            "Emergency mail",
            "--contact-key",
            key,
            "--safety-number",
            number,
        ],
        &[],
    );
    let invite = issued.trim();
    let id = invite.rsplit('/').nth(2).expect("share id");
    stranger
        .cmd(&["share", "request"], &[invite])
        .assert()
        .failure()
        .stderr(predicate::str::contains("CLI-VAULT-VAULT-SHAREUNAVAILABLE"));
    let first = contact.out(&["share", "request"], &[invite]);
    assert!(first.contains("ready_ms="));
    assert_eq!(contact.out(&["share", "request"], &[invite]), first);
    contact
        .cmd(&["share", "claim"], &[invite])
        .assert()
        .failure();
    assert!(!contact.out(&["list"], &[]).contains("Emergency mail"));
    assert_eq!(owner.out(&["share", "list"], &[]), first);
    owner.out(&["share", "revoke", id], &[]);
    contact
        .cmd(&["share", "request"], &[invite])
        .assert()
        .failure()
        .stderr(predicate::str::contains("CLI-VAULT-VAULT-SHAREUNAVAILABLE"));
    assert_eq!(owner.out(&["share", "list"], &[]).len(), 0);
}
