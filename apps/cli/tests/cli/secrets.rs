//! `rs-pass secrets` and `read` end to end.

mod ansible;

#[cfg(unix)]
mod fifo;
mod ini;
mod recipients;

use crate::Vault;

fn write(vault: &Vault, name: &str, text: &str) -> String {
    let path = vault.dir.path().join(name);
    std::fs::write(&path, text).expect("write");
    path.to_str().expect("utf-8 path").to_owned()
}

#[test]
fn encrypt_decrypt_and_exec_env() {
    let vault = Vault::init();
    let plain = write(&vault, "app.env", "API_KEY=abc123\nDEBUG=1\n");
    let enc_path = vault.dir.path().join("app.rs-pass.env");
    let enc_arg = enc_path.to_str().expect("utf-8").to_owned();
    vault.out(&["secrets", "encrypt", &plain, "-o", &enc_arg], &[]);
    let enc = std::fs::read_to_string(&enc_path).expect("encrypted");
    assert!(enc.starts_with("API_KEY=ENC[rsp1,") && !enc.contains("abc123"));
    assert_eq!(
        vault.out(&["secrets", "decrypt", &enc_arg], &[]),
        "API_KEY=abc123\nDEBUG=1\n"
    );
    #[cfg(unix)]
    {
        let shown = vault.out(
            &[
                "secrets",
                "exec-env",
                &enc_arg,
                "--",
                "sh",
                "-c",
                "printf %s \"$API_KEY\"",
            ],
            &[],
        );
        assert_eq!(shown, "abc123");
        let read = vault.out(&["secrets", "exec-file", &enc_arg, "--", "cat", "{}"], &[]);
        assert_eq!(read, "API_KEY=abc123\nDEBUG=1\n");
    }
    let recipients = vault.out(&["secrets", "recipients", &enc_arg], &[]);
    assert!(recipients.starts_with("vault ") && !recipients.contains("STALE"));
}

/// Editors and `exec-file` children write beside the plaintext (swap, backup files).
#[cfg(unix)]
#[test]
fn exec_file_temp_dir_is_owner_only() {
    let vault = Vault::init();
    let plain = write(&vault, "app.env", "API_KEY=abc123\n");
    let enc = vault.dir.path().join("app.rs-pass.env");
    let enc_arg = enc.to_str().expect("utf-8").to_owned();
    vault.out(&["secrets", "encrypt", &plain, "-o", &enc_arg], &[]);
    let mode = vault.out(
        &[
            "secrets",
            "exec-file",
            &enc_arg,
            "--",
            "sh",
            "-c",
            "ls -ld \"$(dirname \"$1\")\" | cut -c1-10",
            "_",
            "{}",
        ],
        &[],
    );
    assert_eq!(mode.trim_end(), "drwx------");
}

#[test]
fn rotate_changes_ciphertext_and_pubkey_prints_key() {
    let vault = Vault::init();
    let plain = write(&vault, "cfg.json", "{\"password\": \"hunter2\"}\n");
    let enc = vault.dir.path().join("cfg.rs-pass.json");
    let enc_arg = enc.to_str().expect("utf-8").to_owned();
    vault.out(&["secrets", "encrypt", &plain, "-o", &enc_arg], &[]);
    let before = std::fs::read_to_string(&enc).expect("read");
    vault.out(&["secrets", "rotate", &enc_arg], &[]);
    let after = std::fs::read_to_string(&enc).expect("read");
    assert_ne!(before, after);
    assert!(
        vault
            .out(&["secrets", "decrypt", &enc_arg], &[])
            .contains("hunter2")
    );
    assert!(vault.out(&["secrets", "pubkey"], &[]).starts_with("rspk1-"));
}

#[test]
fn read_resolves_item_field_references() {
    let vault = Vault::init();
    vault.out(
        &["add", "login", "--title", "Database", "--username", "app"],
        &["s3cret"],
    );
    let out = vault.out(&["read", "rs-pass://-/Database/password"], &[]);
    assert_eq!(out.trim_end(), "s3cret");
    vault
        .cmd(&["read", "rs-pass://-/Missing/password"], &[])
        .assert()
        .failure();
}

#[test]
fn ansible_vault_file_imports_into_encrypted_yaml() {
    let vault = Vault::init();
    let fixture = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../crates/devsecrets/tests/fixtures/ansible/vault-1.1.yaml"
    );
    let out = vault.dir.path().join("vars.rs-pass.yaml");
    let out_arg = out.to_str().expect("utf-8").to_owned();
    vault.out(
        &[
            "secrets",
            "import",
            "ansible-vault",
            fixture,
            "--format",
            "yaml",
            "-o",
            &out_arg,
        ],
        &["fixture-password-1"],
    );
    let plain = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../crates/devsecrets/tests/fixtures/ansible/plain.yaml"
    ))
    .expect("plain");
    let decrypted = vault.out(&["secrets", "decrypt", &out_arg], &[]);
    let first_key = plain
        .lines()
        .next()
        .and_then(|l| l.split(':').next())
        .expect("key");
    assert!(decrypted.contains(first_key), "{decrypted}");
    assert!(
        std::fs::read_to_string(&out)
            .expect("out")
            .contains("ENC[rsp1,")
    );
}

/// `-` reads what follows the credential lines; it must not wait on the held stdin lock.
#[test]
fn stdin_file_after_credentials() {
    let vault = Vault::init();
    let output = vault
        .cmd(
            &["secrets", "encrypt", "-", "--format", "yaml"],
            &["foo: bar"],
        )
        .timeout(std::time::Duration::from_secs(5))
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let enc = String::from_utf8(output).expect("utf-8");
    assert!(enc.contains("ENC[rsp1,") && !enc.contains(": bar"), "{enc}");
    let lines: Vec<&str> = enc.lines().collect();
    let plain = vault
        .cmd(&["secrets", "decrypt", "-", "--format", "yaml"], &lines)
        .timeout(std::time::Duration::from_secs(5))
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    assert_eq!(String::from_utf8(plain).expect("utf-8"), "foo: bar\n");
}
