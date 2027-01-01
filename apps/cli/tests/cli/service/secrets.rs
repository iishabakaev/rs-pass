//! Service-token recipients reuse user-key files and work without an online vault.

mod diagnostics;

use std::path::{Path, PathBuf};
use std::time::Duration;

use rs_pass_crypto::SecretKey;
use rs_pass_devsecrets::{Format, RecipientInfo};
use rs_pass_vault::{Role, ServiceAccount, Vault};
use secrecy::SecretString;

use crate::{PASSWORD, bare};

struct Server {
    url: String,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Server {
    fn start(database: &Path) -> Self {
        let config = rs_pass_server::Config {
            database_url: database.display().to_string(),
            ..rs_pass_server::Config::default()
        };
        let (address, receive) = std::sync::mpsc::channel();
        let (stop, shutdown) = tokio::sync::oneshot::channel();
        let thread = std::thread::spawn(move || {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("runtime")
                .block_on(async move {
                    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                        .await
                        .expect("bind");
                    address
                        .send(listener.local_addr().expect("address"))
                        .expect("send");
                    rs_pass_server::serve_until(listener, config, async {
                        let _ = shutdown.await;
                    })
                    .await
                    .expect("serve");
                });
        });
        Self {
            url: format!("http://{}", receive.recv().expect("server address")),
            stop: Some(stop),
            thread: Some(thread),
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.stop.take().expect("shutdown sender").send(());
        self.thread
            .take()
            .expect("server thread")
            .join()
            .expect("server stopped");
    }
}

struct Fixture {
    owner: crate::Vault,
    token: PathBuf,
    other: PathBuf,
    public: String,
    server: Option<Server>,
}

impl Fixture {
    fn new() -> Self {
        let owner = crate::Vault::init();
        let server = Server::start(&owner.dir.path().join("server.db"));
        let secret_key = SecretKey::parse(&owner.secret_key).expect("secret key");
        let mut vault =
            Vault::unlock(&owner.path, &SecretString::from(PASSWORD), &secret_key).expect("owner");
        vault.sync_attach_server(&server.url, None).expect("attach");
        vault
            .put(super::login(vault.id(), "CI/Deploy", "reference-secret"))
            .expect("item");
        let token = vault
            .create_service_account("ci", Role::Viewer)
            .expect("account");
        let account = ServiceAccount::parse(&token).expect("token");
        let public = account.member_key().expect("member").public.to_text();
        let other = vault
            .create_service_account("other", Role::Viewer)
            .expect("other account");
        vault.sync_now().expect("sync");
        let token_path = owner.dir.path().join("token");
        let other_path = owner.dir.path().join("other-token");
        std::fs::write(&token_path, token.as_bytes()).expect("token file");
        std::fs::write(&other_path, other.as_bytes()).expect("other token file");
        Self {
            owner,
            token: token_path,
            other: other_path,
            public,
            server: Some(server),
        }
    }

    fn stop_server(&mut self) {
        let server = self.server.take().expect("running server");
        let address = server
            .url
            .strip_prefix("http://")
            .expect("local address")
            .to_owned();
        drop(server);
        assert!(
            std::net::TcpStream::connect(address).is_err(),
            "offline fixture"
        );
    }

    fn service(&self, command: &str) -> assert_cmd::Command {
        let mut cmd = bare();
        cmd.args(["service", "secrets", "--token-file"])
            .arg(&self.token)
            .arg(command)
            .env_remove("RS_PASS_SERVICE_TOKEN")
            .env(
                "RS_PASS_DATA_DIR",
                self.owner.dir.path().join("no-local-vault"),
            )
            .timeout(Duration::from_secs(10));
        cmd
    }

    fn encrypted(&self, name: &str, plain: &str, user_recipient: bool) -> PathBuf {
        let input = self.owner.dir.path().join(name);
        let output = self.owner.dir.path().join(format!("encrypted-{name}"));
        std::fs::write(&input, plain).expect("plaintext");
        let mut cmd = self.owner.cmd(&["secrets", "encrypt"], &[]);
        cmd.arg(&input).arg("-o").arg(&output);
        if user_recipient {
            cmd.args(["--no-vault", "--recipient", &self.public]);
        }
        cmd.assert().success();
        std::fs::remove_file(input).expect("remove plaintext");
        output
    }

    fn owner_vault(&self) -> Vault {
        Vault::unlock(
            &self.owner.path,
            &SecretString::from(PASSWORD),
            &SecretKey::parse(&self.owner.secret_key).expect("secret key"),
        )
        .expect("owner")
    }
}

#[test]
fn addressed_user_files_decrypt_offline_without_a_local_vault_or_unlock() {
    let mut fixture = Fixture::new();
    fixture.stop_server();
    fixture
        .service("pubkey")
        .assert()
        .success()
        .stdout(format!("{}\n", fixture.public));
    let plain = "API_KEY=inline-secret\nDEBUG=1\n";
    let encrypted = fixture.encrypted("app.env", plain, true);
    let recipients =
        rs_pass_devsecrets::recipients(&std::fs::read(&encrypted).expect("file"), Format::Env)
            .expect("recipients");
    assert!(matches!(
        recipients.as_slice(),
        [RecipientInfo::User { .. }]
    ));
    fixture
        .service("decrypt")
        .arg(&encrypted)
        .assert()
        .success()
        .stdout(plain);
    let output = fixture.owner.dir.path().join("decrypted.env");
    fixture
        .service("decrypt")
        .arg(&encrypted)
        .arg("-o")
        .arg(&output)
        .assert()
        .success()
        .stdout("");
    assert_eq!(std::fs::read_to_string(output).expect("output"), plain);
    fixture
        .service("decrypt")
        .args(["-", "--format", "env"])
        .write_stdin(std::fs::read(&encrypted).expect("encrypted stdin"))
        .assert()
        .success()
        .stdout(plain);
    fixture
        .service("decrypt")
        .arg(&encrypted)
        .arg("--in-place")
        .assert()
        .success()
        .stdout("");
    assert_eq!(
        std::fs::read_to_string(encrypted).expect("replaced file"),
        plain
    );
    assert!(!fixture.owner.dir.path().join("no-local-vault").exists());
}

#[test]
fn owner_updatekeys_adds_and_removes_the_service_account_as_an_existing_user_recipient() {
    let mut fixture = Fixture::new();
    fixture.stop_server();
    let encrypted = fixture.encrypted("keys.env", "KEY=shared-file-secret\n", false);
    fixture
        .service("decrypt")
        .arg(&encrypted)
        .assert()
        .failure()
        .stdout("");
    fixture
        .owner
        .cmd(&["secrets", "updatekeys"], &[])
        .arg(&encrypted)
        .args(["--recipient", &fixture.public])
        .assert()
        .success();
    fixture
        .service("decrypt")
        .arg(&encrypted)
        .assert()
        .success()
        .stdout("KEY=shared-file-secret\n");
    let recipients =
        rs_pass_devsecrets::recipients(&std::fs::read(&encrypted).expect("file"), Format::Env)
            .expect("recipients");
    let fingerprint = recipients
        .iter()
        .find_map(|recipient| match recipient {
            RecipientInfo::User { fingerprint } => Some(fingerprint),
            RecipientInfo::Vault { .. } => None,
        })
        .expect("user fingerprint");
    fixture
        .owner
        .cmd(&["secrets", "updatekeys"], &[])
        .arg(&encrypted)
        .args(["--remove", fingerprint])
        .assert()
        .success();
    fixture
        .service("decrypt")
        .arg(&encrypted)
        .assert()
        .failure()
        .stdout("");
    fixture
        .owner
        .cmd(&["secrets", "decrypt"], &[])
        .arg(&encrypted)
        .assert()
        .success()
        .stdout("KEY=shared-file-secret\n");
}

#[test]
fn wrong_account_and_tampering_preserve_output_and_never_start_the_child() {
    let mut fixture = Fixture::new();
    fixture.stop_server();
    let encrypted = fixture.encrypted("private.env", "KEY=must-stay-private\n", true);
    let output = fixture.owner.dir.path().join("existing-output");
    std::fs::write(&output, "unchanged").expect("existing output");
    let failed = bare()
        .args(["service", "secrets", "--token-file"])
        .arg(&fixture.other)
        .args(["decrypt"])
        .arg(&encrypted)
        .arg("-o")
        .arg(&output)
        .assert()
        .failure()
        .stdout("")
        .get_output()
        .clone();
    assert!(!String::from_utf8_lossy(&failed.stderr).contains("must-stay-private"));
    assert_eq!(
        std::fs::read_to_string(&output).expect("preserved output"),
        "unchanged"
    );
    let mut tampered = std::fs::read(&encrypted).expect("ciphertext");
    let prefix = b"ENC[rsp1,";
    let index = tampered
        .windows(prefix.len())
        .position(|bytes| bytes == prefix)
        .expect("value")
        + prefix.len();
    tampered[index] = if tampered[index] == b'A' { b'B' } else { b'A' };
    std::fs::write(&encrypted, tampered).expect("tampered file");
    fixture
        .service("decrypt")
        .arg(&encrypted)
        .arg("-o")
        .arg(&output)
        .assert()
        .failure()
        .stdout("");
    assert_eq!(
        std::fs::read_to_string(&output).expect("preserved output"),
        "unchanged"
    );
    #[cfg(unix)]
    {
        let marker = fixture.owner.dir.path().join("child-started");
        for command in ["exec-env", "exec-file"] {
            fixture
                .service(command)
                .arg(&encrypted)
                .args(["--", "sh", "-c", "touch \"$1\"", "_"])
                .arg(&marker)
                .assert()
                .failure()
                .stdout("");
            assert!(
                !marker.exists(),
                "child must not start after integrity failure"
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn offline_execution_clears_the_inherited_token_for_environment_temp_file_and_fifo() {
    let mut fixture = Fixture::new();
    fixture.stop_server();
    let encrypted = fixture.encrypted("exec.env", "API_KEY=child-secret\n", true);
    let token = std::fs::read_to_string(&fixture.token).expect("token");
    fixture
        .service("exec-env")
        .arg(&encrypted)
        .env("RS_PASS_SERVICE_TOKEN", &token)
        .args([
            "--",
            "sh",
            "-c",
            r#"test "${RS_PASS_SERVICE_TOKEN-unset}" = unset && printf '%s' "$API_KEY""#,
        ])
        .assert()
        .success()
        .stdout("child-secret");
    for fifo in [false, true] {
        let mut cmd = fixture.service("exec-file");
        cmd.arg(&encrypted).env("RS_PASS_SERVICE_TOKEN", &token);
        if fifo {
            cmd.arg("--fifo");
        }
        let output = cmd.args(["--", "sh", "-c",
            r#"test "${RS_PASS_SERVICE_TOKEN-unset}" = unset || exit 90; printf '%s\n' "$1"; cat "$1"; exit 7"#,
            "_", "{}"])
            .assert().code(7).get_output().stdout.clone();
        let shown = String::from_utf8(output).expect("utf-8 output");
        let (path, plain) = shown.split_once('\n').expect("path and file");
        assert_eq!(plain, "API_KEY=child-secret\n");
        assert!(!Path::new(path).exists(), "temporary file or FIFO removed");
        assert!(
            !Path::new(path)
                .parent()
                .expect("temporary directory")
                .exists()
        );
    }
    let explicit = fixture.encrypted(
        "explicit.env",
        "RS_PASS_SERVICE_TOKEN=explicit-file-value\n",
        true,
    );
    fixture
        .service("exec-env")
        .arg(explicit)
        .env("RS_PASS_SERVICE_TOKEN", token)
        .args(["--", "sh", "-c", r#"printf '%s' "$RS_PASS_SERVICE_TOKEN""#])
        .assert()
        .success()
        .stdout("explicit-file-value");
}

#[cfg(unix)]
#[test]
fn execution_cleans_reference_caches_before_propagating_child_failure() {
    let fixture = Fixture::new();
    let vault = fixture.owner_vault();
    let plain = format!("PASSWORD=rs-pass://{}/CI%2FDeploy/password\n", vault.id());
    let encrypted = fixture.encrypted("cleanup.env", &plain, true);
    for (command, fifo) in [
        ("exec-env", false),
        ("exec-file", false),
        ("exec-file", true),
    ] {
        for missing_binary in [false, true] {
            let temporary = tempfile::tempdir().expect("owned temporary root");
            let mut cmd = fixture.service(command);
            cmd.arg(&encrypted).env("TMPDIR", temporary.path());
            if fifo {
                cmd.arg("--fifo");
            }
            if missing_binary {
                cmd.args(["--", "/rs-pass-missing-child-binary", "{}"]);
                cmd.assert().code(1).stdout("");
            } else {
                let script = if command == "exec-env" {
                    r#"
                        test "$PASSWORD" = reference-secret || exit 90
                        test -n "$(find "$TMPDIR" -type f -name '*.rspass' -print)" || exit 91
                        exit 7
                    "#
                } else {
                    r#"
                        grep -q '^PASSWORD=reference-secret$' "$1" || exit 90
                        test -n "$(find "$TMPDIR" -type f -name '*.rspass' -print)" || exit 91
                        exit 7
                    "#
                };
                cmd.args(["--", "sh", "-c", script, "_", "{}"]);
                cmd.assert().code(7).stdout("");
            }
            assert_eq!(
                std::fs::read_dir(temporary.path())
                    .expect("temporary root")
                    .count(),
                0,
                "{command} fifo={fifo} missing_binary={missing_binary} left a cache or plaintext path"
            );
        }
    }
}

#[test]
fn references_sync_once_and_fail_before_output_when_the_server_is_unavailable() {
    let mut fixture = Fixture::new();
    let vault = fixture.owner_vault();
    let prefix = vault.id().to_string()[..8].to_owned();
    let plain = format!(
        "INLINE=offline-value\nPASSWORD=rs-pass://{prefix}/CI%2FDeploy/password\nUSER=rs-pass://{}/CI%2FDeploy/username\n",
        vault.id()
    );
    let encrypted = fixture.encrypted("refs.env", &plain, true);
    fixture
        .service("decrypt")
        .arg(&encrypted)
        .arg("--resolve")
        .assert()
        .success()
        .stdout("INLINE=offline-value\nPASSWORD=reference-secret\nUSER=app\n");
    assert_eq!(
        super::service_reads(&vault),
        1,
        "one sync for both references to the same vault"
    );
    fixture.stop_server();
    fixture
        .service("decrypt")
        .arg(&encrypted)
        .assert()
        .success()
        .stdout(plain);
    let output = fixture.owner.dir.path().join("existing-output");
    std::fs::write(&output, "unchanged").expect("existing output");
    fixture
        .service("decrypt")
        .arg(&encrypted)
        .arg("--resolve")
        .arg("-o")
        .arg(&output)
        .assert()
        .failure()
        .stdout("");
    assert_eq!(
        std::fs::read_to_string(output).expect("preserved output"),
        "unchanged"
    );
    #[cfg(unix)]
    {
        let marker = fixture.owner.dir.path().join("child-started");
        fixture
            .service("exec-env")
            .arg(&encrypted)
            .args(["--", "sh", "-c", "touch \"$1\"", "_"])
            .arg(&marker)
            .assert()
            .failure()
            .stdout("");
        assert!(
            !marker.exists(),
            "unresolved references must prevent child execution"
        );
    }
}
