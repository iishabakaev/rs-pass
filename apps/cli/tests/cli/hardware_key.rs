use std::fs;
use std::os::unix::fs::PermissionsExt as _;

use assert_cmd::Command;
use predicates::prelude::PredicateBooleanExt as _;
use predicates::str::contains;
use secrecy::{ExposeSecret as _, SecretString};

use crate::{PASSWORD, Vault, bare};

// Model the ykman ABI and a configured variable-length HMAC-SHA1 slot. The same subprocess
// sends the touch prompt on stderr and prints exactly the raw 20-byte response in hex.
const YKMAN: &str = r#"#!/usr/bin/env python3
import hashlib, hmac, os, sys
args = sys.argv[1:]
assert len(args) == 4 and args[:3] == ["otp", "calculate", "2"]
assert len(args[3]) == 32
assert sys.stdin.read() == ""
challenge = bytes.fromhex(args[3])
mode = os.environ["RS_PASS_TEST_YUBIKEY"]
response = hmac.new(bytes([1 if mode != "other" else 2]) * 20, challenge, hashlib.sha1).hexdigest()
print("Touch your YubiKey...", file=sys.stderr)
if mode == "missing":
    print(response, file=sys.stderr)
    sys.exit(1)
print(response + ("unexpected" if mode == "malformed" else ""))
"#;

struct Fixture {
    vault: Vault,
    path: std::ffi::OsString,
}

impl Fixture {
    fn new() -> Self {
        let vault = Vault::init();
        let fixture = vault.dir.path().join("ykman");
        fs::write(&fixture, YKMAN).expect("write fixture");
        fs::set_permissions(&fixture, fs::Permissions::from_mode(0o700)).expect("chmod");
        let original_path = std::env::var_os("PATH").expect("PATH for Python");
        let path = std::env::join_paths(
            std::iter::once(vault.dir.path().to_owned())
                .chain(std::env::split_paths(&original_path)),
        )
        .expect("fixture PATH");
        Self { vault, path }
    }

    fn local(&self, command: &mut Command, mode: &str) {
        command
            .env("RS_PASS_DATA_DIR", self.vault.dir.path())
            .env("PATH", &self.path)
            .env("RS_PASS_TEST_YUBIKEY", mode)
            .env_remove("RS_PASS_SECRET_KEY_FILE")
            .env_remove("RS_PASS_SESSION");
    }

    fn manage(&self, args: &[&str], mode: &str) -> Command {
        let mut cmd = self.vault.cmd(args, &[]);
        self.local(&mut cmd, mode);
        cmd
    }

    fn unlock(&self, mode: &str, password: &str) -> Command {
        let mut cmd = bare();
        cmd.args(["--password-stdin", "--no-keystore", "--yubikey", "--vault"])
            .arg(&self.vault.path)
            .arg("list")
            .write_stdin(format!("{password}\n"));
        self.local(&mut cmd, mode);
        cmd
    }
}

#[test]
fn yubi_key_unlock_requires_the_enrolled_slot_and_password_and_allows_recovery() {
    let f = Fixture::new();
    let enroll = &["hardware-key", "enroll"];
    f.unlock("correct", PASSWORD)
        .assert()
        .failure()
        .stderr(contains("no YubiKey enrollment"));
    f.manage(enroll, "missing")
        .assert()
        .failure()
        .stderr(contains("did not answer"));
    f.manage(enroll, "malformed")
        .assert()
        .failure()
        .stderr(contains("did not answer"));
    f.manage(&["hardware-key", "status"], "missing")
        .assert()
        .success()
        .stdout(contains("No YubiKey enrolled"));
    f.manage(enroll, "correct")
        .assert()
        .success()
        .stdout(contains("slot 2"));
    f.manage(enroll, "missing")
        .assert()
        .failure()
        .stderr(contains("remove the current"));
    f.unlock("correct", "wrong password")
        .assert()
        .failure()
        .stderr(contains("wrong master password or YubiKey"));
    f.unlock("other", PASSWORD)
        .assert()
        .failure()
        .stderr(contains("wrong master password or YubiKey"));
    f.unlock("missing", PASSWORD)
        .assert()
        .failure()
        .stderr(contains("did not answer").and(contains("Touch your YubiKey...").not()));
    f.unlock("correct", PASSWORD).assert().success();

    let vault_id = rs_pass_vault::Vault::peek_id(&f.vault.path).expect("vault ID");
    let sidecar = f
        .vault
        .dir
        .path()
        .join("hardware-keys")
        .join(format!("{vault_id}.yubikey"));
    assert_eq!(
        fs::metadata(&sidecar)
            .expect("sidecar metadata")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let mut bytes = fs::read(&sidecar).expect("enrollment");
    *bytes.last_mut().expect("sealed tag") ^= 1;
    fs::write(&sidecar, bytes).expect("replace sealed tag");
    f.unlock("correct", PASSWORD)
        .assert()
        .failure()
        .stderr(contains("wrong master password or YubiKey"));

    // Normal credentials still open the vault without ever asking the absent token.
    f.manage(&["list"], "missing").assert().success();
    f.manage(&["hardware-key", "remove"], "missing")
        .assert()
        .success();
    f.unlock("correct", PASSWORD)
        .assert()
        .failure()
        .stderr(contains("no YubiKey enrollment"));
    f.manage(&["list"], "missing").assert().success();
}

#[test]
fn yubi_key_enrollment_is_local_and_stale_after_rekey() {
    let f = Fixture::new();
    f.manage(&["hardware-key", "enroll"], "correct")
        .assert()
        .success();
    let backup = f.vault.dir.path().join("backup.rspass");
    rs_pass_vault::backup(&f.vault.path, &backup).expect("vault backup");
    let password = SecretString::from(PASSWORD);
    let old_key = rs_pass_crypto::SecretKey::parse(&f.vault.secret_key).expect("old key");
    let another_device = tempfile::tempdir().expect("second profile");
    let restored = rs_pass_vault::yubikey::EnrollmentStore::new(another_device.path(), &backup);
    assert_eq!(
        restored.status().expect("backup status"),
        rs_pass_vault::yubikey::Status::Absent
    );
    rs_pass_vault::Vault::unlock(&backup, &password, &old_key).expect("ordinary backup unlock");

    let rekeyed =
        rs_pass_vault::rekey_account(std::slice::from_ref(&f.vault.path), &password, &old_key)
            .expect("rekey");
    f.unlock("missing", PASSWORD)
        .assert()
        .failure()
        .stderr(contains("stale"));
    let mut enroll = bare();
    f.local(&mut enroll, "correct");
    enroll
        .args(["--password-stdin", "--no-keystore", "--vault"])
        .arg(&f.vault.path)
        .args(["hardware-key", "enroll"])
        .write_stdin(format!(
            "{PASSWORD}\n{}\n",
            rekeyed.kit.secret_key.to_text().expose_secret()
        ))
        .assert()
        .success();
    f.unlock("correct", PASSWORD).assert().success();
}
