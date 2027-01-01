//! Encrypted repository files share the agent's private publication and cleanup lifecycle.

use std::io::{BufRead as _, BufReader};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::channel;

use rs_pass_crypto::{DataKey, UserPublicKey};
use rs_pass_devsecrets::{Error, Format, KeyRing, Recipients, Result};
use rs_pass_model::VaultId;
use rs_pass_vault::{Role, ServiceAccount};
use serde_json::json;
use zeroize::Zeroizing;

use super::{
    Agent, PausingRelay, Setup, owner_vault, password, service_reads, setup, snapshot, spawn_server,
};
use crate::bare;

struct NoKeys;

impl KeyRing for NoKeys {
    fn vault_id(&self) -> Option<VaultId> {
        None
    }

    fn wrap_for_vault(&self, _: &DataKey, _: &[u8; 16]) -> Result<(VaultId, u32, Vec<u8>)> {
        Err(Error::NoRecipient)
    }

    fn unwrap_from_vault(&self, _: VaultId, _: u32, _: &[u8], _: &[u8; 16]) -> Result<DataKey> {
        Err(Error::NoRecipient)
    }

    fn user(&self) -> Option<UserPublicKey> {
        None
    }

    fn open_for_user(&self, _: &[u8], _: &[u8; 16]) -> Result<DataKey> {
        Err(Error::NoRecipient)
    }

    fn resolve(&self, _: &str) -> Result<Zeroizing<String>> {
        Err(Error::NoRecipient)
    }
}

fn encrypted(setup: &Setup, name: &str, plain: &[u8], format: Format) -> PathBuf {
    let account = ServiceAccount::parse(&std::fs::read_to_string(&setup.token).expect("token"))
        .expect("service account");
    let recipients = Recipients {
        vault: false,
        users: vec![account.member_key().expect("member key").public],
    };
    let bytes =
        rs_pass_devsecrets::encrypt(plain, format, &recipients, &NoKeys).expect("encrypted file");
    let path = setup.dir.path().join(name);
    std::fs::write(&path, bytes).expect("source file");
    path
}

impl Agent {
    fn from_file(
        setup: &Setup,
        output: &Path,
        file: &Path,
        options: &[&str],
        refresh: u64,
    ) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rs-pass"));
        command
            .args(["agent", "--token-file"])
            .arg(&setup.token)
            .arg("--output-dir")
            .arg(output)
            .arg("--secrets-file")
            .arg(file)
            .arg("--refresh")
            .arg(refresh.to_string())
            .args(options)
            .env_remove("RS_PASS_SERVICE_TOKEN")
            .env_remove("RS_PASS_LOG")
            .env("RS_PASS_DATA_DIR", setup.dir.path().join("no-local-vault"))
            .env("RS_PASS_VAULT", "ignored-environment-vault")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().expect("agent child");
        let stderr = child.stderr.take().expect("stderr pipe");
        let (send, events) = channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines() {
                if send.send(line.expect("stderr line")).is_err() {
                    break;
                }
            }
        });
        Self {
            child,
            events,
            stderr: String::new(),
        }
    }
}

fn offline_setup() -> (Setup, PausingRelay) {
    let dir = tempfile::tempdir().expect("directory");
    let relay = PausingRelay::start(&spawn_server(&dir.path().join("server.db")));
    let mut a = owner_vault(dir.path(), "a.rspass", &relay.url, "CI/Deploy", "s3cret");
    let b = owner_vault(dir.path(), "b.rspass", &relay.url, "Other", "unused");
    let token = a
        .create_service_account("ci", Role::Viewer)
        .expect("service account");
    a.sync_now().expect("publish membership");
    let path = dir.path().join("token");
    std::fs::write(&path, token.as_bytes()).expect("token file");
    // Keep the listener bound: a closed ephemeral port can be reused by another test.
    relay.go_offline();
    (
        Setup {
            dir,
            a,
            b,
            token: path,
        },
        relay,
    )
}

#[test]
fn inline_files_render_all_formats_offline_with_private_snapshots_and_preserved_sources() {
    let (setup, relay) = offline_setup();
    let formats: [(&str, Format, &[u8], &[u8]); 6] = [
        (
            "json",
            Format::Json,
            br#"{"KEY":"offline-file-secret","COUNT":7}"#,
            b"{\n  \"KEY\": \"offline-file-secret\",\n  \"COUNT\": 7\n}\n",
        ),
        (
            "yaml",
            Format::Yaml,
            b"KEY: offline-file-secret\nCOUNT: 7\n",
            b"KEY: offline-file-secret\nCOUNT: 7\n",
        ),
        (
            "toml",
            Format::Toml,
            b"KEY = \"offline-file-secret\"\nCOUNT = 7\n",
            b"KEY = \"offline-file-secret\"\nCOUNT = 7\n",
        ),
        (
            "env",
            Format::Env,
            b"KEY=offline-file-secret\nCOUNT=7\n",
            b"KEY=offline-file-secret\nCOUNT=7\n",
        ),
        (
            "ini",
            Format::Ini,
            b"[app]\nKEY=offline-file-secret\nCOUNT=7\n",
            b"[app]\nKEY=offline-file-secret\nCOUNT=7\n",
        ),
        (
            "bin",
            Format::Binary,
            b"\0offline-file-secret\xff\n",
            b"\0offline-file-secret\xff\n",
        ),
    ];
    for (extension, format, plain, expected) in formats {
        let file = encrypted(&setup, &format!("app.rs-pass.{extension}"), plain, format);
        let original = std::fs::read(&file).expect("encrypted source");
        let source = if extension == "env" {
            let link = setup.dir.path().join("mounted.env");
            symlink(&file, &link).expect("source symlink");
            link
        } else {
            file.clone()
        };
        let output = setup.dir.path().join("rendered");
        let mut agent = Agent::from_file(&setup, &output, &source, &[], 60);
        agent.event("agent: ready");
        let snapshot = output.join(format!("secrets.{extension}"));
        assert_eq!(
            std::fs::read(&snapshot).expect("rendered snapshot"),
            expected
        );
        assert_eq!(
            std::fs::metadata(&snapshot)
                .expect("snapshot")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&output)
                .expect("output")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(std::fs::read(&file).expect("preserved source"), original);
        agent.signal(rustix::process::Signal::TERM);
        agent.finish(0);
        assert!(!output.exists());
        assert_eq!(agent.stderr, "agent: ready\n");
    }
    assert!(!setup.dir.path().join("no-local-vault").exists());
    relay.assert_no_request();
}

#[test]
fn encrypted_source_replacement_refreshes_atomically_and_a_new_invalid_token_cleans_output() {
    let setup = setup();
    let source = encrypted(
        &setup,
        "app.unknown",
        br#"{"KEY":"first-file-secret"}"#,
        Format::Json,
    );
    let output = setup.dir.path().join("rendered");
    let mut agent = Agent::from_file(&setup, &output, &source, &["--format", "json"], 1);
    agent.event("agent: ready");
    let inode = std::fs::metadata(output.join("secrets.json"))
        .expect("first snapshot")
        .ino();
    let replacement = encrypted(
        &setup,
        "replacement.json",
        br#"{"KEY":"second-file-secret"}"#,
        Format::Json,
    );
    std::fs::rename(replacement, &source).expect("replace encrypted source");
    agent.event("agent: updated");
    assert_eq!(snapshot(&output), json!({"KEY":"second-file-secret"}));
    assert_ne!(
        std::fs::metadata(output.join("secrets.json"))
            .expect("new snapshot")
            .ino(),
        inode
    );
    std::fs::write(&setup.token, "new-invalid-file-token").expect("replace token");
    agent.finish(1);
    assert!(!output.exists());
    for private in [
        "first-file-secret",
        "second-file-secret",
        "new-invalid-file-token",
    ] {
        assert!(!agent.stderr.contains(private));
    }
    assert_eq!(
        service_reads(&setup.a),
        0,
        "inline files need no relay reads"
    );
}

#[test]
fn references_are_opt_in_and_fresh_resolved_snapshots_fail_closed_after_revocation() {
    let mut setup = setup();
    let reference = format!("rs-pass://{}/CI%2FDeploy/password", setup.a.id());
    let username = format!("rs-pass://{}/CI%2FDeploy/username", setup.a.id());
    let plain = serde_json::to_vec(
        &json!({"INLINE":"inline-secret", "PASSWORD":reference, "USER":username}),
    )
    .expect("JSON");
    let source = encrypted(&setup, "refs.json", &plain, Format::Json);
    let output = setup.dir.path().join("rendered");
    let mut literal = Agent::from_file(&setup, &output, &source, &[], 60);
    literal.event("agent: ready");
    assert_eq!(
        snapshot(&output),
        json!({"INLINE":"inline-secret", "PASSWORD":reference, "USER":username})
    );
    literal.signal(rustix::process::Signal::TERM);
    literal.finish(0);
    assert_eq!(service_reads(&setup.a), 0);
    let mut resolved = Agent::from_file(&setup, &output, &source, &["--resolve"], 1);
    resolved.event("agent: ready");
    assert_eq!(
        snapshot(&output),
        json!({"INLINE":"inline-secret", "PASSWORD":"s3cret", "USER":"app"})
    );
    assert_eq!(service_reads(&setup.a), 1, "both references share one pull");
    password(&mut setup.a, "CI/Deploy", "changed-reference-secret");
    resolved.event("agent: updated");
    assert_eq!(
        snapshot(&output),
        json!({"INLINE":"inline-secret", "PASSWORD":"changed-reference-secret", "USER":"app"})
    );
    let member = setup.a.service_accounts().expect("service accounts")[0].0;
    setup.a.remove_member(member).expect("remove account");
    setup.a.sync_now().expect("publish revocation");
    resolved.finish(1);
    assert!(!output.exists());
    for private in [
        "inline-secret",
        "s3cret",
        "changed-reference-secret",
        &reference,
        &username,
    ] {
        assert!(!resolved.stderr.contains(private));
    }
}

#[test]
fn tampered_plaintext_and_wrong_recipient_files_never_publish_or_leak_parse_details() {
    let setup = setup();
    let source = encrypted(
        &setup,
        "private.json",
        br#"{"private-field":"must-stay-private"}"#,
        Format::Json,
    );
    let original = std::fs::read(&source).expect("encrypted source");
    let mut tampered = original.clone();
    let marker = b"ENC[rsp1,";
    let offset = tampered
        .windows(marker.len())
        .position(|bytes| bytes == marker)
        .expect("ciphertext")
        + marker.len();
    tampered[offset] = if tampered[offset] == b'A' { b'B' } else { b'A' };
    let other_key = rs_pass_crypto::UserKeyset::generate()
        .expect("other recipient")
        .public_key()
        .expect("public key");
    let wrong = rs_pass_devsecrets::encrypt(
        br#"{"private-field":"must-stay-private"}"#,
        Format::Json,
        &Recipients {
            vault: false,
            users: vec![other_key],
        },
        &NoKeys,
    )
    .expect("wrong-recipient file");
    for bytes in [
        tampered,
        wrong,
        br#"{"private-field":"must-stay-private"}"#.to_vec(),
        b"private-parse-input".to_vec(),
    ] {
        std::fs::write(&source, &bytes).expect("invalid source");
        let output = setup.dir.path().join("rendered");
        let mut agent = Agent::from_file(&setup, &output, &source, &[], 60);
        agent.finish(1);
        assert!(!output.exists());
        assert!(!agent.stderr.contains("agent: ready"));
        for private in [
            "must-stay-private",
            "private-field",
            "private-parse-input",
            source.to_str().expect("source path"),
        ] {
            assert!(!agent.stderr.contains(private));
        }
        assert_eq!(std::fs::read(&source).expect("preserved source"), bytes);
    }
    std::fs::write(&source, original).expect("valid source");
    let output = setup.dir.path().join("rendered");
    let mut agent = Agent::from_file(&setup, &output, &source, &[], 1);
    agent.event("agent: ready");
    std::fs::write(&source, "private-corrupt-refresh").expect("corrupt source");
    agent.finish(1);
    assert!(
        !output.exists(),
        "failed refresh removes a previously valid snapshot"
    );
    assert!(!agent.stderr.contains("private-corrupt-refresh"));
}

#[test]
fn invalid_file_option_combinations_fail_before_credentials_and_output_creation() {
    let dir = tempfile::tempdir().expect("directory");
    let output = dir.path().join("rendered");
    for options in [
        vec![],
        vec!["--secrets-file", "-"],
        vec!["--format", "json"],
        vec!["--resolve"],
        vec!["--field", "KEY=rs-pass://a/b/c", "--format", "json"],
        vec!["--field", "KEY=rs-pass://a/b/c", "--resolve"],
        vec![
            "--field",
            "KEY=rs-pass://a/b/c",
            "--secrets-file",
            "/nonexistent/source",
        ],
    ] {
        bare()
            .args([
                "agent",
                "--token-file",
                "/nonexistent/token",
                "--output-dir",
            ])
            .arg(&output)
            .args(options)
            .env_remove("RS_PASS_SERVICE_TOKEN")
            .assert()
            .code(2)
            .stdout("");
        assert!(!output.exists());
    }
}

#[test]
fn nonregular_and_oversized_sources_fail_without_waiting_or_publishing() {
    let setup = setup();
    let fifo = setup.dir.path().join("source-fifo");
    nix::unistd::mkfifo(
        &fifo,
        nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
    )
    .expect("FIFO");
    let oversized = setup.dir.path().join("large-source");
    std::fs::File::create(&oversized)
        .expect("source file")
        .set_len(16 * 1024 * 1024 + 1)
        .expect("oversized file");
    for source in [&fifo, &oversized, setup.dir.path()] {
        let output = setup.dir.path().join("rendered");
        let mut agent = Agent::from_file(&setup, &output, source, &["--format", "json"], 60);
        agent.finish(1);
        assert!(!output.exists());
        assert!(!agent.stderr.contains("agent: ready"));
    }
}

#[test]
fn reference_and_serialized_size_limits_refuse_the_entire_snapshot() {
    for (value, copies, message) in [
        (
            "x".repeat(9 * 1024 * 1024),
            2,
            "agent could not decrypt every secret file value",
        ),
        (
            "\0".repeat(3 * 1024 * 1024),
            1,
            "agent decrypted output exceeds 16 MiB",
        ),
    ] {
        let mut setup = setup();
        password(&mut setup.a, "CI/Deploy", &value);
        let reference = format!("rs-pass://{}/CI%2FDeploy/password", setup.a.id());
        let plain = serde_json::to_vec(&json!({"values": vec![&reference; copies]}))
            .expect("reference document");
        let source = encrypted(&setup, "limited.json", &plain, Format::Json);
        let output = setup.dir.path().join("rendered");
        let mut agent = Agent::from_file(&setup, &output, &source, &["--resolve"], 60);
        agent.finish(1);
        assert!(
            !output.exists(),
            "oversized values never publish a snapshot"
        );
        assert!(!agent.stderr.contains("agent: ready"));
        assert!(agent.stderr.contains(message), "{}", agent.stderr);
        assert!(!agent.stderr.contains(&reference));
        assert!(!agent.stderr.contains("xxxxxxxxxxxxxxxx"));
        assert!(!agent.stderr.as_bytes().contains(&0));
        assert_eq!(service_reads(&setup.a), 1, "resolve through one fresh pull");
    }
}

#[test]
fn integrity_and_reference_length_checks_precede_any_network_lookup() {
    let setup = setup();
    let reference = format!("rs-pass://{}/CI%2FDeploy/password", setup.a.id());
    let plain =
        serde_json::to_vec(&json!({"PASSWORD": reference, "INLINE": "private-integrity-value"}))
            .expect("reference document");
    let source = encrypted(&setup, "integrity.json", &plain, Format::Json);
    let mut tampered = std::fs::read(&source).expect("encrypted source");
    let marker = b"ENC[rsp1,";
    let offset = tampered
        .windows(marker.len())
        .position(|bytes| bytes == marker)
        .expect("encrypted inline value")
        + marker.len();
    tampered[offset] = if tampered[offset] == b'A' { b'B' } else { b'A' };
    std::fs::write(&source, tampered).expect("tamper source");
    let output = setup.dir.path().join("rendered");
    let mut agent = Agent::from_file(&setup, &output, &source, &["--resolve"], 60);
    agent.finish(1);
    assert!(!output.exists());
    assert_eq!(
        service_reads(&setup.a),
        0,
        "integrity fails before reference fetch"
    );
    assert!(!agent.stderr.contains("private-integrity-value"));

    let long = format!(
        "rs-pass://{}/{}/password",
        setup.a.id(),
        "private-long-item".repeat(257)
    );
    assert!(long.len() > 4096);
    let plain = serde_json::to_vec(&json!({"PASSWORD": long})).expect("long reference document");
    let source = encrypted(&setup, "long.json", &plain, Format::Json);
    let mut agent = Agent::from_file(&setup, &output, &source, &["--resolve"], 60);
    agent.finish(1);
    assert!(!output.exists());
    assert_eq!(
        service_reads(&setup.a),
        0,
        "long reference fails before lookup"
    );
    assert!(!agent.stderr.contains("private-long-item"));
}
