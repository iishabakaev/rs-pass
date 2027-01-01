//! End-to-end CLI tests. The vault `test-util` dev-dependency feature also
//! reaches the test build of the binary, so it opens fast-KDF vaults;
//! `--no-keystore` keeps the OS keystore untouched.

mod cli {
    mod activity_travel;
    mod admin_changes;
    mod diagnostics;
    mod flow;
    mod generate;
    #[cfg(unix)]
    mod hardware_key;
    mod hotp;
    mod import_export;
    mod kinds;
    mod local_v2;
    #[cfg(unix)]
    mod mcp;
    mod output;
    mod p2p;
    mod secrets;
    mod service;
    #[cfg(unix)]
    mod session;
    mod sharing;
    mod snapshot;
    #[cfg(unix)]
    mod ssh;
    mod sync;
    mod totp;
}

use std::path::PathBuf;

use assert_cmd::Command;
use assert_cmd::cargo::cargo_bin_cmd;
use secrecy::{ExposeSecret, SecretString};
use tempfile::TempDir;

pub(crate) const PASSWORD: &str = "orbit-velvet-cactus-lantern-91";

/// Fresh vault in a temp dir and its Secret Key.
pub(crate) struct Vault {
    pub(crate) dir: TempDir,
    pub(crate) path: PathBuf,
    pub(crate) secret_key: String,
}

/// `rs-pass` without vault access (`generate`, `totp <uri>`).
pub(crate) fn bare() -> Command {
    let mut cmd = cargo_bin_cmd!("rs-pass");
    cmd.env_remove("RS_PASS_VAULT");
    cmd
}

impl Vault {
    /// Created through the library with fast KDF params; `init` itself is
    /// covered in `flow`, at production cost.
    pub(crate) fn init() -> Self {
        let dir = TempDir::new().expect("temp dir");
        let path = dir.path().join("vault.rspass");
        let (_, kit) = rs_pass_vault::Vault::create_for_tests(&path, &SecretString::from(PASSWORD))
            .expect("vault");
        let secret_key = kit.secret_key.to_text().expose_secret().to_owned();
        Self {
            dir,
            path,
            secret_key,
        }
    }

    /// Unlocking command; `lines` follow master password and Secret Key on stdin.
    pub(crate) fn cmd(&self, args: &[&str], lines: &[&str]) -> Command {
        let mut cmd = bare();
        cmd.args(["--password-stdin", "--no-keystore", "--vault"])
            .arg(&self.path)
            .args(args);
        let mut stdin = format!("{PASSWORD}\n{}\n", self.secret_key);
        for line in lines {
            stdin.push_str(line);
            stdin.push('\n');
        }
        cmd.write_stdin(stdin);
        cmd
    }

    /// Stdout of a successful command.
    pub(crate) fn out(&self, args: &[&str], lines: &[&str]) -> String {
        let output = self
            .cmd(args, lines)
            .assert()
            .success()
            .get_output()
            .clone();
        String::from_utf8(output.stdout).expect("utf-8 stdout")
    }
}
