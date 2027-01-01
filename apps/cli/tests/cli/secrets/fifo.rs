//! FIFO execution keeps plaintext out of regular files and follows the child's lifetime.

use std::path::Path;
use std::time::Duration;

use crate::Vault;

fn encrypted_binary(vault: &Vault) -> (String, Vec<u8>) {
    let plain = b"binary-secret\0\xff\n".repeat(32 * 1024);
    let input = vault.dir.path().join("secret.bin");
    let output = vault.dir.path().join("secret.rs-pass.bin");
    std::fs::write(&input, &plain).expect("plaintext fixture");
    let output = output.to_str().expect("utf-8").to_owned();
    vault.out(
        &[
            "secrets",
            "encrypt",
            input.to_str().expect("utf-8"),
            "-o",
            &output,
        ],
        &[],
    );
    std::fs::remove_file(input).expect("remove plaintext fixture");
    (output, plain)
}

fn assert_removed(path: &str) {
    let path = Path::new(path);
    assert!(!path.exists(), "temporary path removed");
    assert!(!path.parent().expect("private directory").exists());
}

#[test]
fn fifo_streams_large_binary_once_with_private_permissions_and_removes_path() {
    let vault = Vault::init();
    let (encrypted, plain) = encrypted_binary(&vault);
    let script = r#"
        test -p "$1" || exit 90
        test "$(ls -ld "$1" | cut -c1-10)" = prw------- || exit 91
        test "$(ls -ld "$(dirname "$1")" | cut -c1-10)" = drwx------ || exit 92
        printf '%s\n' "$1"
        cat "$1"
    "#;
    let output = vault
        .cmd(
            &[
                "secrets",
                "exec-file",
                "--fifo",
                &encrypted,
                "--",
                "sh",
                "-c",
                script,
                "_",
                "{}",
            ],
            &[],
        )
        .timeout(Duration::from_secs(5))
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let newline = output.iter().position(|byte| *byte == b'\n').expect("path");
    let path = std::str::from_utf8(&output[..newline]).expect("utf-8 path");
    assert_eq!(&output[newline + 1..], plain);
    assert_removed(path);
}

#[test]
fn fifo_does_not_wait_for_an_absent_or_finished_reader_and_preserves_exit_code() {
    let vault = Vault::init();
    let (encrypted, _) = encrypted_binary(&vault);
    for script in [
        r#"printf '%s' "$1"; exit 7"#,
        r#"head -c 1 "$1" >/dev/null; printf '%s' "$1"; exit 7"#,
    ] {
        let output = vault
            .cmd(
                &[
                    "secrets",
                    "exec-file",
                    &encrypted,
                    "--fifo",
                    "--",
                    "sh",
                    "-c",
                    script,
                    "_",
                    "{}",
                ],
                &[],
            )
            .timeout(Duration::from_secs(5))
            .assert()
            .code(7)
            .get_output()
            .stdout
            .clone();
        assert_removed(std::str::from_utf8(&output).expect("utf-8 path"));
    }
}

#[test]
fn fifo_closes_an_empty_stream_so_the_reader_reaches_eof() {
    let vault = Vault::init();
    let encrypted = vault.dir.path().join("empty.rs-pass.bin");
    let encrypted = encrypted.to_str().expect("utf-8");
    vault.out(
        &[
            "secrets", "encrypt", "-", "--format", "binary", "-o", encrypted,
        ],
        &[],
    );
    vault
        .cmd(
            &[
                "secrets",
                "exec-file",
                "--fifo",
                encrypted,
                "--",
                "cat",
                "{}",
            ],
            &[],
        )
        .timeout(Duration::from_secs(5))
        .assert()
        .success()
        .stdout("");
}

#[test]
fn fifo_is_removed_when_command_cannot_start_or_is_signalled() {
    let vault = Vault::init();
    let (encrypted, _) = encrypted_binary(&vault);
    let temporary = tempfile::tempdir().expect("temporary root");
    vault
        .cmd(
            &[
                "secrets",
                "exec-file",
                &encrypted,
                "--fifo",
                "--",
                "/rs-pass-missing-command",
                "{}",
            ],
            &[],
        )
        .env("TMPDIR", temporary.path())
        .timeout(Duration::from_secs(5))
        .assert()
        .failure();
    assert_eq!(
        std::fs::read_dir(temporary.path())
            .expect("temporary root")
            .count(),
        0
    );
    let output = vault
        .cmd(
            &[
                "secrets",
                "exec-file",
                &encrypted,
                "--fifo",
                "--",
                "sh",
                "-c",
                r#"printf '%s' "$1"; kill -TERM $$"#,
                "_",
                "{}",
            ],
            &[],
        )
        .timeout(Duration::from_secs(5))
        .assert()
        .failure()
        .get_output()
        .stdout
        .clone();
    assert_removed(std::str::from_utf8(&output).expect("utf-8 path"));
}
