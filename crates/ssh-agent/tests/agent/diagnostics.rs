//! The real agent protocol emits useful diagnostics without copying request data.

use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use signature::Signer as _;
use ssh_agent_lib::proto::Extension;
use tracing::Dispatch;

use super::{Approval, ItemKind, Running, SecretText, bind, host_key, sign, ssh_item, titles};

#[derive(Clone, Default)]
struct Capture(Arc<(Mutex<Vec<u8>>, Condvar)>);

impl std::io::Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.0.lock().expect("log buffer").write_all(bytes)?;
        self.0.1.notify_all();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Capture {
    fn dispatch(&self) -> Dispatch {
        let writer = self.clone();
        Dispatch::new(
            tracing_subscriber::fmt()
                .with_env_filter("off,rs_pass_ssh_agent=trace")
                .with_ansi(false)
                .without_time()
                .with_writer(move || writer.clone())
                .finish(),
        )
    }

    fn after_close(&self) -> String {
        let (buffer, ready) = &*self.0;
        let (bytes, _) = ready
            .wait_timeout_while(
                buffer.lock().expect("log buffer"),
                Duration::from_secs(5),
                |bytes| !String::from_utf8_lossy(bytes).contains("SSH agent connection closed"),
            )
            .expect("log wait");
        let text = String::from_utf8(bytes.clone()).expect("utf-8 log");
        assert!(text.contains("SSH agent connection closed"), "{text}");
        text
    }
}

fn assert_safe(text: &str, agent: &Running, extra: &[&str]) {
    for item in &agent.items {
        let ItemKind::SshKey(key) = &item.kind else {
            unreachable!()
        };
        for value in [
            item.title.as_str(),
            key.private_key.expose(),
            &key.public_key,
            &key.fingerprint,
        ]
        .into_iter()
        .chain(key.hosts.iter().map(String::as_str))
        {
            assert!(
                !text.contains(value),
                "diagnostic leaked a protected fixture"
            );
        }
    }
    assert!(!text.contains(&agent.socket.display().to_string()));
    for value in extra {
        assert!(!text.contains(value), "diagnostic leaked request data");
    }
}

#[test]
fn signing_diagnostics_explain_policy_outcomes_without_key_or_request_data() {
    let (host, host_public) = host_key();
    let host_name = "private-diagnostic-host.example";
    let capture = Capture::default();
    let agent = Running::start_with_dispatch(
        vec![
            ssh_item("private-diagnostic-title", &[host_name]),
            ssh_item("private-other-title", &["private-other-host.example"]),
        ],
        &format!("{host_name} {host_public}\n"),
        Approval::Once,
        Some(capture.dispatch()),
    );
    let key = agent.public(0);
    let mut client = agent.client();
    client.extension(bind(&host, false)).expect("bind");
    assert_eq!(titles(&mut client), ["private-diagnostic-title"]);
    let challenge = b"private-diagnostic-signing-challenge";
    sign(&mut client, &key, challenge).expect("approved signature");
    *agent.approver.answer.lock().expect("answer") = Approval::Deny;
    assert!(sign(&mut client, &key, challenge).is_err());
    *agent.approver.answer.lock().expect("answer") = Approval::ForProcess(Duration::from_secs(60));
    sign(&mut client, &key, challenge).expect("process approval");
    sign(&mut client, &key, challenge).expect("remembered approval");
    assert_eq!(agent.asked(), 3);
    assert!(sign(&mut client, &agent.public(1), challenge).is_err());
    let (_, absent_public) = host_key();
    let absent = ssh_key::PublicKey::from_openssh(&absent_public).expect("absent key");
    assert!(sign(&mut client, &absent, challenge).is_err());
    client
        .lock("private-diagnostic-lock-password".into())
        .expect("lock");
    assert_eq!(titles(&mut client), Vec::<String>::new());
    drop(client);

    let text = capture.after_close();
    assert!(
        !text.contains(&format!("{challenge:?}")),
        "diagnostic leaked signing bytes"
    );
    for message in [
        "SSH agent connection opened",
        "SSH agent identities listed",
        "SSH agent signing requested",
        "SSH agent signature created",
        "SSH agent lock requested",
    ] {
        assert!(text.contains(message), "missing {message}: {text}");
    }
    for outcome in ["once", "denied", "process", "remembered"] {
        assert!(text.contains(&format!("outcome=\"{outcome}\"")), "{text}");
    }
    for cause in ["wrong_host", "key_not_found"] {
        assert!(text.contains(&format!("cause=\"{cause}\"")), "{text}");
    }
    assert_safe(
        &text,
        &agent,
        &[
            "private-diagnostic-signing-challenge",
            "private-diagnostic-lock-password",
            &host_public,
            &absent_public,
        ],
    );
    let peer = agent.approver.last.lock().expect("last approval");
    let exe = peer
        .as_ref()
        .and_then(|request| request.peer.as_ref())
        .and_then(|peer| peer.exe.as_ref());
    if let Some(exe) = exe {
        assert!(!text.contains(exe), "diagnostic leaked executable path");
    }
}

#[test]
fn bind_diagnostics_classify_failures_without_extension_payloads() {
    let (host, host_public) = host_key();
    let (other, _) = host_key();
    let capture = Capture::default();
    let agent = Running::start_with_dispatch(
        vec![ssh_item("private-bind-key-title", &[])],
        "",
        Approval::Once,
        Some(capture.dispatch()),
    );
    let mut client = agent.client();
    let data = b"private-bind-session-id".to_vec();
    let forged = Extension::new_message(ssh_agent_lib::proto::extension::SessionBind {
        host_key: host.public_key().key_data().clone(),
        session_id: data.clone(),
        signature: other.try_sign(&data).expect("forged signature"),
        is_forwarding: false,
    })
    .expect("extension");
    assert!(client.extension(forged).is_err());
    client.extension(bind(&host, false)).expect("valid bind");
    assert!(client.extension(bind(&host, false)).is_err());
    let mut malformed = bind(&host, false);
    malformed.details = Vec::new().into();
    assert!(client.extension(malformed).is_err());
    assert!(
        client
            .extension(Extension {
                name: "private-unknown-extension@example".into(),
                details: b"private-unknown-extension-data".to_vec().into(),
            })
            .is_err()
    );
    drop(client);
    let text = capture.after_close();
    for cause in ["bad_bind", "rebind", "malformed_extension"] {
        assert!(text.contains(&format!("cause=\"{cause}\"")), "{text}");
    }
    assert!(text.contains("SSH agent extension unsupported"), "{text}");
    assert_safe(
        &text,
        &agent,
        &[
            &host_public,
            "private-bind-session-id",
            "private-unknown-extension@example",
            "private-unknown-extension-data",
        ],
    );
}

#[test]
fn private_key_failure_is_classified_without_copying_key_data() {
    let mut item = ssh_item("private-malformed-key-title", &[]);
    let ItemKind::SshKey(key) = &mut item.kind else {
        unreachable!()
    };
    key.private_key = SecretText::from("private-malformed-key-data".to_owned());
    let capture = Capture::default();
    let agent =
        Running::start_with_dispatch(vec![item], "", Approval::Once, Some(capture.dispatch()));
    let mut client = agent.client();
    assert!(sign(&mut client, &agent.public(0), b"private-failed-sign-data").is_err());
    drop(client);
    let text = capture.after_close();
    assert!(text.contains("cause=\"key_malformed\""), "{text}");
    assert!(!text.contains("SSH agent signature created"), "{text}");
    assert_safe(&text, &agent, &["private-failed-sign-data"]);
}
