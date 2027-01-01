//! Agent over a real Unix socket, driven by the blocking `ssh-agent-lib` client.
#![cfg(unix)]

use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64ct::{Base64, Encoder, LineEnding};
use rs_pass_model::{Item, ItemId, ItemKind, SecretText, SshKey, Timestamp, VaultId};
use rs_pass_ssh_agent::{
    Approval, ApprovalRequest, Approver, KeyEntry, KeyError, Keys, KnownHostsLookup, SshAgent,
    entry_for, generate_ed25519, private_key_for,
};
use signature::{Signer, Verifier};
use ssh_agent_lib::blocking::Client;
use ssh_agent_lib::proto::extension::SessionBind;
use ssh_agent_lib::proto::{Extension, PublicCredential, SignRequest};
use ssh_key::{PrivateKey, PublicKey};

const RSA_PUB: &str = include_str!("fixtures/rsa.pub");

#[path = "agent/diagnostics.rs"]
mod diagnostics;

fn ssh_item(title: &str, hosts: &[&str]) -> Item {
    let key = generate_ed25519(title).expect("keygen");
    Item {
        id: ItemId::new_random(),
        vault_id: VaultId::from_bytes([1; 16]),
        title: title.into(),
        tags: Vec::new(),
        favorite: false,
        notes: None,
        custom: Vec::new(),
        created: Timestamp(0),
        modified: Timestamp(0),
        deleted_at: None,
        attachments: rs_pass_model::Attachments::default(),
        kind: ItemKind::SshKey(SshKey {
            private_key: SecretText::from(key.private_openssh.to_string()),
            public_key: key.public_openssh,
            fingerprint: key.fingerprint,
            algorithm: "ssh-ed25519".into(),
            passphrase: None,
            hosts: hosts.iter().map(|h| (*h).to_owned()).collect(),
        }),
    }
}

/// Items in memory; `locked` mimics the CLI: no keys while locked.
struct TestKeys {
    items: Vec<Item>,
    locked: Arc<AtomicBool>,
}

impl Keys for TestKeys {
    fn list(&self) -> Vec<KeyEntry> {
        if self.locked.load(Ordering::SeqCst) {
            return Vec::new();
        }
        self.items
            .iter()
            .filter_map(|i| entry_for(i).ok().flatten())
            .collect()
    }

    fn lock(&self) {
        self.locked.store(true, Ordering::SeqCst);
    }

    fn private_key(&self, item: ItemId) -> Result<PrivateKey, KeyError> {
        if self.locked.load(Ordering::SeqCst) {
            return Err(KeyError::Locked);
        }
        let item = self
            .items
            .iter()
            .find(|i| i.id == item)
            .ok_or(KeyError::NotFound)?;
        private_key_for(item)
    }
}

struct TestApprover {
    answer: Mutex<Approval>,
    version: AtomicU64,
    asked: AtomicUsize,
    last: Mutex<Option<ApprovalRequest>>,
}

/// Shares the counters with the test.
struct SharedApprover(Arc<TestApprover>);

impl Approver for SharedApprover {
    fn policy_version(&self) -> Option<u64> {
        let version = self.0.version.load(Ordering::SeqCst);
        (version != u64::MAX).then_some(version)
    }

    fn approve(&self, request: &ApprovalRequest) -> Approval {
        self.0.asked.fetch_add(1, Ordering::SeqCst);
        *self.0.last.lock().expect("lock") = Some(request.clone());
        *self.0.answer.lock().expect("lock")
    }
}

struct Running {
    _dir: tempfile::TempDir,
    socket: PathBuf,
    approver: Arc<TestApprover>,
    locked: Arc<AtomicBool>,
    items: Vec<Item>,
}

impl Running {
    fn start(items: Vec<Item>, known_hosts: &str, answer: Approval) -> Self {
        Self::start_with_dispatch(items, known_hosts, answer, None)
    }

    fn start_with_dispatch(
        items: Vec<Item>,
        known_hosts: &str,
        answer: Approval,
        dispatch: Option<tracing::Dispatch>,
    ) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let socket = dir.path().join("agent.sock");
        let approver = Arc::new(TestApprover {
            answer: Mutex::new(answer),
            asked: AtomicUsize::new(0),
            version: AtomicU64::new(0),
            last: Mutex::new(None),
        });
        let locked = Arc::new(AtomicBool::new(false));
        let keys = TestKeys {
            items: items.clone(),
            locked: Arc::clone(&locked),
        };
        let agent = SshAgent::new(
            keys,
            SharedApprover(Arc::clone(&approver)),
            KnownHostsLookup::parse(known_hosts),
        );
        let listener = std::os::unix::net::UnixListener::bind(&socket).expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        std::thread::spawn(move || {
            let _dispatch = dispatch.as_ref().map(tracing::dispatcher::set_default);
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .build()
                .expect("runtime");
            rt.block_on(async move {
                let listener = tokio::net::UnixListener::from_std(listener).expect("listener");
                let _ = rs_pass_ssh_agent::serve_unix(listener, agent).await;
            });
        });
        Self {
            _dir: dir,
            socket,
            approver,
            locked,
            items,
        }
    }

    fn client(&self) -> Client<UnixStream> {
        Client::new(UnixStream::connect(&self.socket).expect("connect"))
    }

    fn asked(&self) -> usize {
        self.approver.asked.load(Ordering::SeqCst)
    }

    fn public(&self, i: usize) -> PublicKey {
        entry_for(&self.items[i])
            .expect("entry")
            .expect("ssh item")
            .public
    }
}

fn sign(
    client: &mut Client<UnixStream>,
    key: &PublicKey,
    data: &[u8],
) -> Result<ssh_key::Signature, ssh_agent_lib::error::AgentError> {
    client.sign(SignRequest {
        credential: PublicCredential::Key(key.key_data().clone()),
        data: data.to_vec(),
        flags: 0,
    })
}

fn titles(client: &mut Client<UnixStream>) -> Vec<String> {
    let mut t: Vec<String> = client
        .request_identities()
        .expect("identities")
        .into_iter()
        .map(|i| i.comment)
        .collect();
    t.sort();
    t
}

fn rsa_item() -> Item {
    let mut item = ssh_item("rsa", &[]);
    if let ItemKind::SshKey(k) = &mut item.kind {
        RSA_PUB.trim().clone_into(&mut k.public_key);
    }
    item
}

#[test]
fn lists_supported_keys_and_signs_after_approval() {
    let agent = Running::start(
        vec![ssh_item("laptop", &[]), rsa_item()],
        "",
        Approval::Once,
    );
    let mut client = agent.client();
    assert_eq!(titles(&mut client), ["laptop"], "RSA key never listed");
    let key = agent.public(0);
    let sig = sign(&mut client, &key, b"challenge").expect("signed");
    assert!(Verifier::verify(key.key_data(), b"challenge", &sig).is_ok());
    assert_eq!(agent.asked(), 1);
    let rsa = PublicKey::from_openssh(RSA_PUB.trim()).expect("rsa pub");
    assert!(sign(&mut client, &rsa, b"x").is_err(), "RSA key never used");
}

#[test]
fn denied_signature_fails_and_connection_keeps_working() {
    let agent = Running::start(vec![ssh_item("laptop", &[])], "", Approval::Deny);
    let mut client = agent.client();
    assert!(sign(&mut client, &agent.public(0), b"x").is_err());
    assert_eq!(titles(&mut client), ["laptop"]);
}

#[test]
fn a_stronger_policy_invalidates_remembered_signatures_on_a_live_connection() {
    let agent = Running::start(
        vec![ssh_item("laptop", &[])],
        "",
        Approval::ForProcess(Duration::from_secs(60)),
    );
    let mut client = agent.client();
    let key = agent.public(0);
    sign(&mut client, &key, b"first").expect("allowed");
    *agent.approver.answer.lock().expect("answer") = Approval::Deny;
    agent.approver.version.store(1, Ordering::SeqCst);
    assert!(sign(&mut client, &key, b"denied").is_err());
    assert_eq!(agent.asked(), 2);
    *agent.approver.answer.lock().expect("answer") = Approval::Once;
    sign(&mut client, &key, b"verified").expect("allowed once");
    agent.approver.version.store(u64::MAX, Ordering::SeqCst);
    assert!(sign(&mut client, &key, b"after stop").is_err());
    assert_eq!(agent.asked(), 3);
}

#[test]
fn approval_for_process_is_remembered() {
    let agent = Running::start(
        vec![ssh_item("laptop", &[])],
        "",
        Approval::ForProcess(Duration::from_secs(60)),
    );
    let mut client = agent.client();
    let key = agent.public(0);
    sign(&mut client, &key, b"1").expect("first");
    sign(&mut client, &key, b"2").expect("second");
    assert_eq!(agent.asked(), 1);
    let last = agent
        .approver
        .last
        .lock()
        .expect("lock")
        .clone()
        .expect("asked");
    let peer = last.peer.expect("peer known");
    assert_eq!(peer.pid, i32::try_from(std::process::id()).expect("pid"));
    assert!(
        peer.start_time.is_some() && peer.exe.is_some(),
        "remembering needs pid + start time"
    );
}

#[test]
fn ssh_add_lock_locks_the_keys() {
    let agent = Running::start(vec![ssh_item("laptop", &[])], "", Approval::Once);
    let mut client = agent.client();
    client.lock("ignored".into()).expect("lock");
    assert_eq!(titles(&mut client), Vec::<String>::new());
    assert!(
        client.unlock("ignored".into()).is_err(),
        "unlock needs the vault, not an agent password"
    );
}

#[test]
fn locked_vault_serves_nothing() {
    let agent = Running::start(vec![ssh_item("laptop", &[])], "", Approval::Once);
    agent.locked.store(true, Ordering::SeqCst);
    let mut client = agent.client();
    assert_eq!(titles(&mut client), Vec::<String>::new());
    assert!(sign(&mut client, &agent.public(0), b"x").is_err());
    assert_eq!(agent.asked(), 0);
}

/// Server host key and a `session-bind` it signed.
fn bind(host: &PrivateKey, forwarding: bool) -> Extension {
    let session_id = b"session-id-from-kex".to_vec();
    let signature = host.try_sign(&session_id).expect("host sign");
    Extension::new_message(SessionBind {
        host_key: host.public_key().key_data().clone(),
        session_id,
        signature,
        is_forwarding: forwarding,
    })
    .expect("extension")
}

fn host_key() -> (PrivateKey, String) {
    let generated = generate_ed25519("host").expect("host key");
    let private = PrivateKey::from_openssh(generated.private_openssh.as_bytes()).expect("parse");
    (private, generated.public_openssh)
}

#[test]
fn session_bind_limits_keys_to_destination_hosts() {
    let (host, host_pub) = host_key();
    let known = format!("git.example.com {host_pub}\n");
    let items = vec![
        ssh_item("git", &["*.example.com"]),
        ssh_item("other", &["other.org"]),
        ssh_item("any", &[]),
    ];
    let agent = Running::start(items, &known, Approval::Once);
    let mut client = agent.client();
    assert_eq!(titles(&mut client).len(), 3, "no bind yet: all keys");
    client.extension(bind(&host, false)).expect("bind accepted");
    assert_eq!(titles(&mut client), ["any", "git"]);
    assert!(
        sign(&mut client, &agent.public(1), b"x").is_err(),
        "other host's key refused"
    );
    sign(&mut client, &agent.public(0), b"x").expect("matching key signs");
    let last = agent
        .approver
        .last
        .lock()
        .expect("lock")
        .clone()
        .expect("asked");
    assert_eq!(last.host.as_deref(), Some("*.example.com"));
    assert!(
        client.extension(bind(&host, false)).is_err(),
        "rebind refused"
    );
}

#[test]
fn forged_bind_is_refused() {
    let (host, _) = host_key();
    let (other, _) = host_key();
    let agent = Running::start(vec![ssh_item("any", &[])], "", Approval::Once);
    let mut client = agent.client();
    let session_id = b"sid".to_vec();
    let forged = Extension::new_message(SessionBind {
        host_key: host.public_key().key_data().clone(),
        session_id: session_id.clone(),
        signature: other.try_sign(&session_id).expect("sign"),
        is_forwarding: false,
    })
    .expect("extension");
    assert!(client.extension(forged).is_err());
}

#[test]
fn forwarded_requests_always_prompt() {
    let (host, _) = host_key();
    let agent = Running::start(
        vec![ssh_item("any", &[])],
        "",
        Approval::ForProcess(Duration::from_secs(60)),
    );
    let mut client = agent.client();
    client
        .extension(bind(&host, true))
        .expect("forwarding bind");
    let key = agent.public(0);
    sign(&mut client, &key, b"1").expect("first");
    sign(&mut client, &key, b"2").expect("second");
    assert_eq!(agent.asked(), 2);
    let last = agent
        .approver
        .last
        .lock()
        .expect("lock")
        .clone()
        .expect("asked");
    assert!(last.forwarded);
}

/// Encrypted key whose bcrypt-pbkdf round count is patched after encryption.
fn encrypted_item(rounds: u32) -> Item {
    let mut item = ssh_item("encrypted", &[]);
    let ItemKind::SshKey(key) = &mut item.kind else {
        unreachable!()
    };
    let plain = PrivateKey::from_openssh(key.private_key.expose()).expect("parse");
    let kdf = ssh_key::Kdf::Bcrypt {
        salt: vec![7; 16],
        rounds: 16,
    };
    let encrypted = plain
        .encrypt_with(ssh_key::Cipher::Aes256Ctr, kdf, 1, "pw")
        .expect("encrypt");
    let mut bytes = encrypted.to_bytes().expect("encode").to_vec();
    let mut needle = vec![7; 16];
    needle.extend(16u32.to_be_bytes());
    let at = bytes
        .windows(needle.len())
        .position(|w| w == needle.as_slice())
        .expect("rounds field")
        + 16;
    bytes
        .get_mut(at..at + 4)
        .expect("rounds field")
        .copy_from_slice(&rounds.to_be_bytes());
    // Encode the wire bytes directly so parser rejection is observable in the test.
    let mut buffer = vec![0; bytes.len() * 2];
    let mut encoder = Encoder::<Base64>::new_wrapped(&mut buffer, 70, LineEnding::LF).expect("pem");
    encoder.encode(&bytes).expect("base64");
    let body = encoder.finish().expect("pem");
    key.private_key = SecretText::from(format!(
        "-----BEGIN OPENSSH PRIVATE KEY-----\n{body}\n-----END OPENSSH PRIVATE KEY-----\n"
    ));
    key.passphrase = Some(SecretText::from("pw".to_owned()));
    item
}

#[test]
fn encrypted_key_rounds_limit_is_checked_before_the_passphrase() {
    assert!(private_key_for(&encrypted_item(16)).is_ok());
    let mut at_limit = encrypted_item(1024);
    let ItemKind::SshKey(key) = &mut at_limit.kind else {
        unreachable!()
    };
    key.passphrase = None;
    assert_eq!(private_key_for(&at_limit).err(), Some(KeyError::Passphrase));

    let over = encrypted_item(1025);
    let ItemKind::SshKey(key) = &over.kind else {
        unreachable!()
    };
    let parsed = PrivateKey::from_openssh(key.private_key.expose()).expect("parse");
    assert!(matches!(
        parsed.kdf(),
        ssh_key::Kdf::Bcrypt { rounds: 1025, .. }
    ));
    assert_eq!(private_key_for(&over).err(), Some(KeyError::Malformed));
}

#[test]
fn encrypted_key_with_huge_kdf_rounds_is_refused() {
    let item = encrypted_item(u32::MAX);
    let ItemKind::SshKey(key) = &item.kind else {
        unreachable!()
    };
    assert!(matches!(
        PrivateKey::from_openssh(key.private_key.expose()),
        Err(ssh_key::Error::Crypto)
    ));
    assert_eq!(private_key_for(&item).err(), Some(KeyError::Malformed));
}
