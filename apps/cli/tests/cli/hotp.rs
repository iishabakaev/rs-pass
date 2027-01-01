use predicates::prelude::*;

mod custom;

use crate::{PASSWORD, Vault, bare};

const SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const RFC: &str =
    "otpauth://hotp/ACME:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=0&issuer=ACME";

fn add(vault: &Vault, kind: &str, title: &str, uri: &str) {
    vault
        .cmd(&["add", kind, "--title", title, "--otpauth", uri], &[])
        .assert()
        .success();
}

#[test]
fn explicit_consumption_persists_for_standalone_and_login_items() {
    let vault = Vault::init();
    for (kind, title) in [("totp", "Token"), ("login", "Login")] {
        add(&vault, kind, title, RFC);
        assert_eq!(vault.out(&["hotp", title, "--consume"], &[]), "755224\n");
        assert_eq!(vault.out(&["hotp", title, "--consume"], &[]), "287082\n");
        let detail = vault.out(&["get", title, "--json", "--reveal"], &[]);
        assert!(detail.contains("counter=2"));
        assert_eq!(vault.out(&["hotp", title, "--consume"], &[]), "359152\n");
    }
}

#[test]
fn cli_transfers_authority_only_after_an_explicit_action_and_sync() {
    let first = Vault::init();
    add(&first, "totp", "Token", RFC);
    let folder = first.dir.path().join("shared");
    let folder = folder.to_str().expect("folder path");
    first.out(&["sync", "attach", folder], &[]);
    let backup = tempfile::tempdir().expect("second device directory");
    let second_path = backup.path().join("vault.rspass");
    bare()
        .args(["--password-stdin", "--no-keystore", "--vault"])
        .arg(&second_path)
        .args(["sync", "join", folder])
        .write_stdin(format!("{PASSWORD}\n{}\n", first.secret_key))
        .assert()
        .success();
    let second = Vault {
        dir: backup,
        path: second_path,
        secret_key: first.secret_key.clone(),
    };
    first.out(&["sync"], &[]);
    let devices = second.out(&["sync", "devices", "--json"], &[]);
    let devices: Vec<serde_json::Value> = serde_json::from_str(&devices).expect("devices");
    let second_device = devices
        .iter()
        .find(|device| device["current"] == true)
        .and_then(|device| device["id"].as_str())
        .expect("current device");
    let consume = ["hotp", "Token", "--consume"];
    assert_eq!(first.out(&consume, &[]), "755224\n");
    first.out(&["hotp", "Token", "--transfer-to", second_device], &[]);
    assert_eq!(
        first.out(&["hotp", "Token", "--authority"], &[]).trim(),
        second_device
    );
    for vault in [&first, &second] {
        vault.cmd(&consume, &[]).assert().failure().stdout("");
    }
    first.out(&["sync"], &[]);
    second.out(&["sync"], &[]);
    assert_eq!(second.out(&consume, &[]), "287082\n");
    first.cmd(&consume, &[]).assert().failure().stdout("");
}

#[test]
fn time_based_reads_and_listing_never_consume_hotp() {
    let vault = Vault::init();
    add(&vault, "totp", "Token", RFC);
    for args in [
        vec!["totp", "Token"],
        vec!["get", "Token", "--field", "totp"],
        vec!["get", "Token", "--field", "totp", "--json"],
    ] {
        vault
            .cmd(&args, &[])
            .assert()
            .code(1)
            .stdout("")
            .stderr(predicate::str::contains(SECRET).not());
    }
    for args in [vec!["list"], vec!["search", "Token"], vec!["get", "Token"]] {
        vault
            .cmd(&args, &[])
            .assert()
            .success()
            .stdout(predicate::str::contains(SECRET).not());
    }
    assert_eq!(vault.out(&["hotp", "Token", "--consume"], &[]), "755224\n");
}

#[test]
fn consumption_flag_is_required_and_time_override_is_refused() {
    let vault = Vault::init();
    add(&vault, "totp", "Token", RFC);
    vault
        .cmd(&["hotp", "Token"], &[])
        .assert()
        .code(2)
        .stdout("")
        .stderr(predicate::str::contains("--consume"));
    vault
        .cmd(&["hotp", "Token", "--consume", "--at", "59"], &[])
        .assert()
        .code(2)
        .stdout("");
    assert_eq!(vault.out(&["hotp", "Token", "--consume"], &[]), "755224\n");
}

#[test]
fn uri_argument_is_refused_before_unlock_without_seed_in_error() {
    for uri in [
        RFC.to_owned(),
        RFC.replace("otpauth://", "OTPAUTH://"),
        RFC.replace("otpauth://", "otpauth:"),
        format!(" {RFC} "),
    ] {
        bare()
            .args(["hotp", &uri])
            .assert()
            .code(2)
            .stdout("")
            .stderr(predicate::str::contains(SECRET).not());
        bare()
            .args(["hotp", &uri, "--consume"])
            .assert()
            .code(2)
            .stdout("")
            .stderr(
                predicate::str::contains("requires a stored item")
                    .and(predicate::str::contains(SECRET).not()),
            );
    }
}

#[test]
fn json_preserves_full_counter_and_exhaustion_prints_nothing() {
    let vault = Vault::init();
    let counter = u64::MAX - 1;
    let uri = RFC.replace("counter=0", &format!("counter={counter}"));
    add(&vault, "totp", "Token", &uri);
    let output = vault.out(&["hotp", "Token", "--consume", "--json"], &[]);
    let json: serde_json::Value = serde_json::from_str(&output).expect("JSON");
    assert_eq!(json["counter"], counter.to_string());
    let code = json["code"].as_str().expect("code");
    assert_eq!(code.len(), 6);
    assert!(code.bytes().all(|b| b.is_ascii_digit()));
    vault
        .cmd(&["hotp", "Token", "--consume"], &[])
        .assert()
        .code(1)
        .stdout("")
        .stderr(predicate::str::contains(SECRET).not());
    let stored = vault.out(&["get", "Token", "--reveal", "--json"], &[]);
    assert!(stored.contains(&format!("counter={}", u64::MAX)));
}

#[test]
fn non_hotp_and_trashed_items_return_no_code() {
    let vault = Vault::init();
    let time_uri = RFC.replace("hotp/", "totp/").replace("&counter=0", "");
    add(&vault, "totp", "Timed", &time_uri);
    vault
        .cmd(&["hotp", "Timed", "--consume"], &[])
        .assert()
        .code(1)
        .stdout("")
        .stderr(predicate::str::contains(SECRET).not());
    add(&vault, "totp", "Token", RFC);
    vault.out(&["rm", "Token"], &[]);
    vault
        .cmd(&["hotp", "Token", "--consume"], &[])
        .assert()
        .code(1)
        .stdout("");
    vault.out(&["restore", "Token"], &[]);
    assert_eq!(vault.out(&["hotp", "Token", "--consume"], &[]), "755224\n");
}
