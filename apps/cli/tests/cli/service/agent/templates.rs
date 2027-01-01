//! Literal templates preserve raw secrets and the agent's fail-closed refresh lifecycle.

use std::io::{BufRead as _, BufReader};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc::channel;
use std::time::Duration;

use super::{Agent, Setup, password, service_reads, setup};
use crate::bare;

impl Agent {
    fn from_template(
        setup: &Setup,
        output: &Path,
        template: &Path,
        fields: &[String],
        refresh: u64,
    ) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rs-pass"));
        command
            .args(["agent", "--token-file"])
            .arg(&setup.token)
            .arg("--output-dir")
            .arg(output)
            .arg("--template")
            .arg(template)
            .arg("--refresh")
            .arg(refresh.to_string())
            .env_remove("RS_PASS_SERVICE_TOKEN")
            .env_remove("RS_PASS_LOG")
            .env("RS_PASS_DATA_DIR", setup.dir.path().join("no-local-vault"))
            .env("RS_PASS_VAULT", "ignored-environment-vault")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for field in fields {
            command.arg("--field").arg(field);
        }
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

#[test]
fn literal_templates_preserve_raw_values_without_recursive_expansion_and_pull_once() {
    let mut setup = setup();
    let secret = "quote\" slash\\ newline\n雪 {{USERNAME}} {{unknown}}";
    password(&mut setup.a, "CI/Deploy", secret);
    let template = setup.dir.path().join("private-template-text");
    let source = "password={{PASSWORD}}\nuser={{USERNAME}}\nrepeat={{PASSWORD}}\nescape={{{{PASSWORD}}\nstandalone=}}\n";
    std::fs::write(&template, source).expect("template");
    let linked = setup.dir.path().join("template-link");
    symlink(&template, &linked).expect("credential-mount symlink");
    let fields = [
        format!("PASSWORD=rs-pass://{}/CI%2FDeploy/password", setup.a.id()),
        format!("USERNAME=rs-pass://{}/CI%2FDeploy/username", setup.a.id()),
    ];
    let output = setup.dir.path().join("rendered");
    let mut agent = Agent::from_template(&setup, &output, &linked, &fields, 60);
    agent.event("agent: ready");
    let expected = format!("password={secret}\nuser=app\nrepeat={secret}\n")
        + "escape={{PASSWORD}}\nstandalone=}}\n";
    assert_eq!(
        std::fs::read_to_string(output.join("secrets.txt")).expect("rendered template"),
        expected
    );
    for (path, mode) in [(&output, 0o700), (&output.join("secrets.txt"), 0o600)] {
        assert_eq!(
            std::fs::metadata(path)
                .expect("private output")
                .permissions()
                .mode()
                & 0o777,
            mode
        );
    }
    assert!(!output.join("secrets.json").exists());
    assert_eq!(std::fs::read_to_string(&template).expect("source"), source);
    assert_eq!(service_reads(&setup.a), 1, "both fields share a pull");
    agent.signal(rustix::process::Signal::TERM);
    agent.finish(0);
    assert!(!output.exists());
    assert!(!setup.dir.path().join("no-local-vault").exists());
    for private in [secret, source, fields[0].as_str(), "private-template-text"] {
        assert!(!agent.stderr.contains(private), "template or field leaked");
    }
}

#[test]
fn refreshed_templates_and_values_replace_snapshots_then_corruption_removes_them() {
    let mut setup = setup();
    let template = setup.dir.path().join("private-refresh-template");
    std::fs::write(&template, "first={{PASSWORD}}").expect("template");
    let fields = [format!(
        "PASSWORD=rs-pass://{}/CI%2FDeploy/password",
        setup.a.id()
    )];
    let output = setup.dir.path().join("rendered");
    let mut agent = Agent::from_template(&setup, &output, &template, &fields, 1);
    agent.event("agent: ready");
    let inode = std::fs::metadata(output.join("secrets.txt"))
        .expect("snapshot")
        .ino();
    let replacement = setup.dir.path().join("next-template");
    std::fs::write(&replacement, "second={{PASSWORD}}").expect("new template");
    std::fs::rename(replacement, &template).expect("atomic template replacement");
    agent.event("agent: updated");
    assert_eq!(
        std::fs::read_to_string(output.join("secrets.txt")).expect("updated"),
        "second=s3cret"
    );
    assert_ne!(
        std::fs::metadata(output.join("secrets.txt"))
            .expect("replaced")
            .ino(),
        inode
    );
    password(&mut setup.a, "CI/Deploy", "private-rotated-template-secret");
    agent.event("agent: updated");
    assert_eq!(
        std::fs::read_to_string(output.join("secrets.txt")).expect("fresh value"),
        "second=private-rotated-template-secret"
    );
    let reads = service_reads(&setup.a);
    let replacement = setup.dir.path().join("corrupt-template");
    std::fs::write(&replacement, "private-corrupt-prefix{{UNKNOWN_PRIVATE}}")
        .expect("corrupt template");
    std::fs::rename(replacement, &template).expect("atomic corrupt replacement");
    std::fs::write(&setup.token, "private-invalid-token").expect("replace token");
    agent.finish(1);
    assert!(!output.exists());
    assert_eq!(
        service_reads(&setup.a),
        reads,
        "invalid template fails before server reads"
    );
    assert!(
        agent.stderr.contains("template"),
        "template validation precedes token parsing"
    );
    assert!(!agent.stderr.contains("token is invalid"));
    for private in [
        "private-corrupt-prefix",
        "UNKNOWN_PRIVATE",
        "private-invalid-token",
        "private-rotated-template-secret",
        fields[0].as_str(),
    ] {
        assert!(
            !agent.stderr.contains(private),
            "refresh error leaked content"
        );
    }
}

#[test]
fn malformed_or_non_utf8_templates_fail_before_credentials_without_leaking_content() {
    let dir = tempfile::tempdir().expect("directory");
    let template = dir.path().join("private-template-name");
    let output = dir.path().join("rendered");
    let invalid: &[&[u8]] = &[
        b"private-source{{PASSWORD",
        b"private-source{{UNKNOWN_PRIVATE}}",
        b"private-source{{password}}",
        b"private-source{{ PASSWORD }}",
        b"private-source{{PASSWORD|filter}}",
        b"private-source{{include file}}",
        b"private-source{{}}",
        b"private-source\xff",
    ];
    for source in invalid {
        std::fs::write(&template, source).expect("invalid source");
        let result = bare()
            .args([
                "agent",
                "--field",
                "PASSWORD=rs-pass://a/b/password",
                "--template",
            ])
            .arg(&template)
            .arg("--output-dir")
            .arg(&output)
            .env("RS_PASS_SERVICE_TOKEN", "private-invalid-token")
            .env_remove("RS_PASS_LOG")
            .assert()
            .code(1)
            .stdout("")
            .get_output()
            .clone();
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(stderr.contains("template"));
        assert!(!stderr.contains("token is invalid"));
        for private in [
            "private-source",
            "UNKNOWN_PRIVATE",
            "private-invalid-token",
            "private-template-name",
            "rs-pass://a/b/password",
        ] {
            assert!(!stderr.contains(private));
        }
        assert!(!output.exists());
    }
}

#[test]
fn nonregular_and_oversized_templates_fail_without_blocking_or_reading_credentials() {
    let dir = tempfile::tempdir().expect("directory");
    let fifo = dir.path().join("private-fifo");
    nix::unistd::mkfifo(
        &fifo,
        nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
    )
    .expect("FIFO");
    let large = dir.path().join("private-oversized-template");
    std::fs::write(&large, vec![b'x'; 16 * 1024 * 1024 + 1]).expect("oversized template");
    let missing = dir.path().join("private-missing-template");
    let output = dir.path().join("rendered");
    for template in [
        fifo.as_path(),
        dir.path(),
        large.as_path(),
        missing.as_path(),
    ] {
        let result = bare()
            .args([
                "agent",
                "--field",
                "PASSWORD=rs-pass://a/b/password",
                "--template",
            ])
            .arg(template)
            .arg("--output-dir")
            .arg(&output)
            .env("RS_PASS_SERVICE_TOKEN", "private-invalid-token")
            .env_remove("RS_PASS_LOG")
            .timeout(Duration::from_secs(5))
            .assert()
            .code(1)
            .stdout("")
            .get_output()
            .clone();
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(stderr.contains("template"));
        assert!(!stderr.contains("token is invalid"));
        assert!(!stderr.contains("private-"));
        assert!(!output.exists());
    }
}

#[test]
fn unused_declared_bindings_still_require_successful_resolution() {
    let setup = setup();
    let template = setup.dir.path().join("template");
    std::fs::write(&template, "constant-text").expect("constant template");
    let output = setup.dir.path().join("rendered");
    let fields = [
        format!("PASSWORD=rs-pass://{}/CI%2FDeploy/password", setup.a.id()),
        format!(
            "UNUSED=rs-pass://{}/private-missing-item/password",
            setup.a.id()
        ),
    ];
    let mut agent = Agent::from_template(&setup, &output, &template, &fields, 60);
    agent.finish(1);
    assert!(!output.exists());
    assert!(!agent.stderr.contains("agent: ready"));
    assert!(!agent.stderr.contains("s3cret"));
    assert!(!agent.stderr.contains("private-missing-item"));
}

#[test]
fn repeated_placeholders_cannot_amplify_output_past_sixteen_mib() {
    let mut setup = setup();
    password(&mut setup.a, "CI/Deploy", &"x".repeat(1024 * 1024));
    let template = setup.dir.path().join("template");
    let fields = [format!(
        "PASSWORD=rs-pass://{}/CI%2FDeploy/password",
        setup.a.id()
    )];
    let output = setup.dir.path().join("rendered");
    std::fs::write(&template, "{{PASSWORD}}".repeat(16)).expect("exact-limit template");
    let mut agent = Agent::from_template(&setup, &output, &template, &fields, 1);
    agent.event("agent: ready");
    let snapshot = std::fs::read(output.join("secrets.txt")).expect("limit-sized output");
    assert_eq!(snapshot.len(), 16 * 1024 * 1024);
    assert!(snapshot.iter().all(|byte| *byte == b'x'));
    let replacement = setup.dir.path().join("amplifying-template");
    std::fs::write(&replacement, "{{PASSWORD}}".repeat(17)).expect("amplifying template");
    std::fs::rename(replacement, &template).expect("atomic amplifying replacement");
    agent.finish(1);
    assert!(
        !output.exists(),
        "size failure removes the previous full snapshot"
    );
    assert!(!agent.stderr.contains(&fields[0]));
    assert!(!agent.stderr.contains(&"x".repeat(64)));
}

#[test]
fn template_flag_conflicts_and_stdin_fail_before_credentials_or_output() {
    let dir = tempfile::tempdir().expect("directory");
    let output = dir.path().join("rendered");
    let cases: &[&[&str]] = &[
        &["--template", "template"],
        &[
            "--template",
            "-",
            "--field",
            "PASSWORD=rs-pass://a/b/password",
        ],
        &[
            "--template",
            "template",
            "--field",
            "PASSWORD=rs-pass://a/b/password",
            "--secrets-file",
            "encrypted.json",
        ],
        &[
            "--template",
            "template",
            "--field",
            "PASSWORD=rs-pass://a/b/password",
            "--format",
            "json",
        ],
        &[
            "--template",
            "template",
            "--field",
            "PASSWORD=rs-pass://a/b/password",
            "--resolve",
        ],
        &["--template", "template", "--field", "INVALID"],
    ];
    for options in cases {
        bare()
            .args([
                "agent",
                "--token-file",
                "/nonexistent/private-token",
                "--output-dir",
            ])
            .arg(&output)
            .args(*options)
            .env_remove("RS_PASS_SERVICE_TOKEN")
            .assert()
            .code(2)
            .stdout("");
        assert!(!output.exists());
    }
}
