//! `add ssh_key --generate` and `ssh-agent` on a private test endpoint.

use std::io::Write;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
#[cfg(unix)]
use std::time::{Duration, Instant};

use ssh_agent_lib::blocking::Client;
#[cfg(unix)]
use ssh_agent_lib::proto::{PublicCredential, SignRequest};

#[cfg(unix)]
use crate::{PASSWORD, Vault};

const TITLE: &str = "private-ssh-title-cobalt";
#[cfg(unix)]
const DATA: &[u8] = b"private-ssh-signed-cobalt";

#[cfg(unix)]
#[test]
fn generated_key_is_served_and_unapproved_signing_fails() {
    let vault = Vault::init();
    vault.out(&["add", "ssh_key", "--title", TITLE, "--generate"], &[""]);
    let public = vault.out(&["get", TITLE, "--field", "public_key"], &[]);
    assert!(public.starts_with("ssh-ed25519 "), "{public}");

    let directory = vault.dir.path().join("a b'");
    std::fs::create_dir(&directory).expect("socket directory");
    let socket = directory.join("agent.sock");
    let logs = vault.dir.path().join("logs");
    std::fs::create_dir(&logs).expect("log dir");
    let log = logs.join("rs-pass-cli.log");
    let mut agent = Command::new(assert_cmd::cargo::cargo_bin!("rs-pass"))
        .args(["--password-stdin", "--no-keystore", "--vault"])
        .arg(&vault.path)
        .arg("--log-file")
        .arg(&log)
        .env("RS_PASS_LOG", "debug")
        .env("RS_PASS_DATA_DIR", vault.dir.path())
        .args(["ssh-agent", "--socket"])
        .arg(&socket)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn agent");
    agent
        .stdin
        .take()
        .expect("stdin")
        .write_all(format!("{PASSWORD}\n{}\n", vault.secret_key).as_bytes())
        .expect("credentials");
    let deadline = Instant::now() + Duration::from_secs(20);
    let stream = loop {
        if let Ok(stream) = UnixStream::connect(&socket) {
            break stream;
        }
        assert!(Instant::now() < deadline, "agent did not start");
        std::thread::sleep(Duration::from_millis(50));
    };
    // Restricted right after bind; the connect above may win that race.
    let mode = loop {
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(&socket).expect("socket").permissions(),
        ) & 0o777;
        if mode == 0o600 || Instant::now() >= deadline {
            break mode;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(mode, 0o600, "socket mode {mode:o}");
    let mut client = Client::new(stream);
    let identities = client.request_identities().expect("identities");
    let titles: Vec<&str> = identities.iter().map(|i| i.comment.as_str()).collect();
    assert_eq!(titles, [TITLE]);
    let mut assignment = String::new();
    std::io::BufRead::read_line(
        &mut std::io::BufReader::new(agent.stdout.take().expect("stdout")),
        &mut assignment,
    )
    .expect("socket announcement");
    assert_eq!(
        assignment,
        format!(
            "SSH_AUTH_SOCK='{}'; export SSH_AUTH_SOCK;\n",
            socket.display().to_string().replace('\'', r"'\''")
        )
    );
    let other = Vault::init();
    other
        .cmd(
            &["ssh-agent", "--socket", socket.to_str().expect("path")],
            &[],
        )
        .timeout(Duration::from_secs(10))
        .assert()
        .failure()
        .stdout("")
        .stderr(predicates::str::contains("cannot listen"));
    let mut fresh = Client::new(UnixStream::connect(&socket).expect("reconnect"));
    let listed = fresh.request_identities().expect("original identities");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].credential, identities[0].credential);
    // No terminal to approve on: refused.
    let key = identities[0].credential.key_data().clone();
    let signed = client.sign(SignRequest {
        credential: PublicCredential::Key(key),
        data: DATA.to_vec(),
        flags: 0,
    });
    assert!(signed.is_err());
    agent.kill().expect("kill");
    let _ = agent.wait();
    assert_diagnostics(&vault, &log, &public);
}

#[cfg(unix)]
fn assert_diagnostics(vault: &Vault, log: &std::path::Path, public: &str) {
    let captured = std::fs::read_to_string(log).expect("agent log");
    let report = vault
        .cmd(&["debug", "report"], &[])
        .env("RS_PASS_DATA_DIR", vault.dir.path())
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    for text in [
        captured.as_str(),
        &String::from_utf8(report).expect("report"),
    ] {
        for event in [
            "SSH agent identities listed",
            "SSH agent signing requested",
            "outcome=\"denied\"",
        ] {
            assert!(text.contains(event), "missing {event}: {text}");
        }
        for secret in [
            PASSWORD,
            &vault.secret_key,
            TITLE,
            public.trim(),
            std::str::from_utf8(DATA).expect("data"),
            vault.dir.path().to_str().expect("path"),
        ] {
            assert!(!text.contains(secret), "diagnostics leaked fixture data");
        }
    }
}

#[cfg(windows)]
mod windows {
    use std::io::{BufRead as _, BufReader};
    use std::path::Path;

    use secrecy::{ExposeSecret as _, SecretString};
    use zeroize::Zeroizing;

    use super::{Client, Command, Stdio, TITLE, Write};

    struct Agent(std::process::Child);

    impl Drop for Agent {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn start(dir: &Path, pipe: &str, with_key: bool) -> anyhow::Result<Agent> {
        let path = dir.join(if with_key {
            "first.rspass"
        } else {
            "second.rspass"
        });
        let password = SecretString::from("synthetic-vault-password");
        let (_, kit) = rs_pass_vault::Vault::create_for_tests(&path, &password)?;
        let input = Zeroizing::new(format!(
            "{}\n{}\n\n",
            password.expose_secret(),
            kit.secret_key.to_text().expose_secret()
        ));
        let spawn = |args: &[&str]| -> anyhow::Result<Agent> {
            let mut child = Agent(
                Command::new(assert_cmd::cargo::cargo_bin!("rs-pass"))
                    .args(["--password-stdin", "--no-keystore", "--vault"])
                    .arg(&path)
                    .env("RS_PASS_DATA_DIR", dir)
                    .args(args)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()?,
            );
            child
                .0
                .stdin
                .take()
                .expect("stdin")
                .write_all(input.as_bytes())?;
            Ok(child)
        };
        if with_key {
            let mut add = spawn(&["add", "ssh_key", "--title", TITLE, "--generate"])?;
            assert!(add.0.wait()?.success());
        }
        spawn(&["ssh-agent", "--socket", pipe])
    }

    #[test]
    fn occupied_pipe_stays_with_the_agent_that_announced_it() -> anyhow::Result<()> {
        use std::io::Read as _;
        use std::os::windows::io::AsHandle as _;

        let dir = tempfile::tempdir()?;
        let id = dir
            .path()
            .file_name()
            .expect("random name")
            .to_string_lossy();
        let pipe = format!(r"\\.\pipe\rs-pass-test-{id}");
        let mut first = start(dir.path(), &pipe, true)?;
        let mut address = String::new();
        BufReader::new(first.0.stdout.take().expect("stdout")).read_line(&mut address)?;
        assert_eq!(address, format!("serving on {pipe}\n"));
        let list = || -> anyhow::Result<_> {
            let stream = std::fs::File::options()
                .read(true)
                .write(true)
                .open(&pipe)?;
            Ok(Client::new(stream).request_identities()?)
        };
        let original = list()?;
        assert_eq!(original.len(), 1);
        assert_eq!(original[0].comment, TITLE);

        let mut second = start(dir.path(), &pipe, false)?;
        let handle = second.0.as_handle().try_clone_to_owned()?;
        assert_eq!(
            super::super::wait(&handle, 10_000),
            super::super::WAIT_OBJECT_0
        );
        assert!(!second.0.wait()?.success());
        let mut stdout = Vec::new();
        second
            .0
            .stdout
            .take()
            .expect("stdout")
            .read_to_end(&mut stdout)?;
        assert_eq!(stdout, [] as [u8; 0]);
        let mut error = String::new();
        second
            .0
            .stderr
            .take()
            .expect("stderr")
            .read_to_string(&mut error)?;
        assert!(error.contains("cannot listen"));
        let fresh = list()?;
        assert_eq!(fresh.len(), 1);
        assert_eq!(fresh[0].credential, original[0].credential);
        Ok(())
    }
}
