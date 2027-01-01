//! Pairing outcomes preserve the wire behavior without logging join material or addresses.

use std::io::{self, Write};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use base32ct::{Base32Unpadded, Encoding};
use rs_pass_crypto::SigningKey;
use rs_pass_model::{DeviceId, VaultId};
use rs_pass_sync_p2p::{Error, LogSource, Node, NodeConfig, PeerAddr, Relay, join_offer};
use rs_pass_sync_proto::server::{Heads, LogChunk};
use tracing::Dispatch;
use zeroize::Zeroizing;

const PACKAGE: &[u8] = b"private-join-file-and-secret-key";
const CERT: &[u8] = b"private-new-device-certificate";
const TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().expect("log buffer").write_all(bytes)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Capture {
    fn dispatch(&self) -> Dispatch {
        let writer = self.clone();
        Dispatch::new(
            tracing_subscriber::fmt()
                .with_env_filter("off,rs_pass_sync_p2p=trace")
                .with_ansi(false)
                .without_time()
                .with_writer(move || writer.clone())
                .finish(),
        )
    }

    fn text(&self) -> String {
        String::from_utf8(self.0.lock().expect("log buffer").clone()).expect("UTF-8 log")
    }
}

#[derive(Debug)]
struct NoLogs;

impl LogSource for NoLogs {
    fn allowed(&self, _vault: VaultId, _endpoint: &[u8; 32]) -> bool {
        false
    }

    fn join(&self, _vault: VaultId) -> Option<Vec<u8>> {
        None
    }

    fn heads(&self, _vault: VaultId) -> Option<Heads> {
        None
    }

    fn chunk(
        &self,
        _vault: VaultId,
        _device: DeviceId,
        _after: u64,
        _max: usize,
    ) -> Option<LogChunk> {
        None
    }
}

fn node() -> Node {
    let key = SigningKey::generate().expect("device key");
    let config = NodeConfig {
        bind: Some("127.0.0.1:0".parse().expect("loopback address")),
        ..NodeConfig::default()
    };
    Node::start(&key.transport_seed(), &config, Arc::new(NoLogs)).expect("local endpoint")
}

fn assert_event(text: &str, operation: &str, message: &str) {
    assert!(
        text.lines().any(|line| {
            line.contains(&format!("operation=\"{operation}\"")) && line.contains(message)
        }),
        "missing {operation} {message}: {text}"
    );
}

fn assert_private(text: &str, offer: &str, code: &str, addr: &PeerAddr) {
    let mut private = vec![
        offer.to_owned(),
        code.to_owned(),
        String::from_utf8(PACKAGE.to_vec()).expect("ASCII package"),
        String::from_utf8(CERT.to_vec()).expect("ASCII certificate"),
        Base32Unpadded::encode_string(PACKAGE),
        Base32Unpadded::encode_string(CERT),
        format!("{:?}", addr.id),
        iroh::PublicKey::from_bytes(&addr.id)
            .expect("endpoint key")
            .to_string(),
        "private-malformed-offer".to_owned(),
        "private-invalid-relay".to_owned(),
    ];
    private.extend(addr.addrs.iter().cloned());
    for value in private {
        assert_ne!(value, "");
        assert!(
            !text.contains(&value),
            "diagnostic leaked protected fixture"
        );
    }
}

#[test]
fn successful_steps_and_timeout_do_not_disclose_pairing_material() {
    let capture = Capture::default();
    let dispatch = capture.dispatch();
    let node = node();
    let vault = VaultId::new_random();
    let addr = node.addr();
    let (offer, code) = tracing::dispatcher::with_default(&dispatch, || {
        let offer = node
            .offer(vault, Zeroizing::new(PACKAGE.to_vec()), TIMEOUT)
            .expect("offer");
        let (codes_tx, codes_rx) = mpsc::channel();
        let code = std::thread::scope(|scope| {
            let offerer = scope.spawn(|| {
                tracing::dispatcher::with_default(&dispatch, || {
                    node.wait_pairing(|code| {
                        codes_tx.send(code.to_owned()).expect("comparison code");
                        true
                    })
                })
            });
            let joining = join_offer(offer.text(), &NodeConfig::default()).expect("hello");
            let code = joining.code();
            assert!(matches!(
                joining.wait_package(Duration::ZERO),
                Err(Error::Timeout)
            ));
            joining.confirm().expect("confirm");
            assert_eq!(codes_rx.recv_timeout(TIMEOUT).expect("approval"), code);
            assert_eq!(&*joining.wait_package(TIMEOUT).expect("package"), PACKAGE);
            joining.send_cert(CERT.to_vec()).expect("certificate sent");
            let (received_vault, cert) = offerer.join().expect("offerer thread").expect("paired");
            assert_eq!(received_vault, vault);
            assert_eq!(cert, CERT);
            code
        });
        (offer, code)
    });
    node.shutdown();
    let text = capture.text();
    for operation in [
        "offer",
        "join_offer",
        "confirm",
        "wait_package",
        "send_cert",
        "wait_pairing",
    ] {
        assert_event(&text, operation, "P2P pairing operation started");
        assert_event(&text, operation, "P2P pairing operation succeeded");
    }
    assert_event(&text, "wait_package", "P2P pairing operation failed");
    assert!(text.contains("cause=\"timeout\""));
    assert!(text.contains("outcome=\"approved\""));
    // One event per API call, including a single failed and successful package wait.
    assert_eq!(text.lines().count(), 15);
    assert_private(&text, offer.text(), &code, &addr);
}

#[test]
fn malformed_expired_and_invalid_relay_failures_keep_only_fixed_causes() {
    let capture = Capture::default();
    let node = node();
    let addr = node.addr();
    let offer = tracing::dispatcher::with_default(&capture.dispatch(), || {
        assert!(matches!(
            join_offer("private-malformed-offer", &NodeConfig::default()),
            Err(Error::Pairing(_))
        ));
        let offer = node
            .offer(
                VaultId::new_random(),
                Zeroizing::new(PACKAGE.to_vec()),
                Duration::ZERO,
            )
            .expect("expired offer");
        assert!(matches!(
            node.wait_pairing(|_| unreachable!("expired")),
            Err(Error::Pairing(_))
        ));
        assert!(matches!(
            join_offer(offer.text(), &NodeConfig::default()),
            Err(Error::Pairing(_))
        ));
        let config = NodeConfig {
            relay: Relay::Url("private-invalid-relay".to_owned()),
            ..NodeConfig::default()
        };
        let error = join_offer(offer.text(), &config).expect_err("invalid relay");
        assert!(matches!(error, Error::Start(_)));
        assert!(!capture.text().contains(&error.to_string()));
        offer
    });
    node.shutdown();
    let text = capture.text();
    assert_event(&text, "join_offer", "P2P pairing operation failed");
    assert_event(&text, "wait_pairing", "P2P pairing operation failed");
    assert!(text.contains("cause=\"pairing\""));
    assert!(text.contains("cause=\"start\""));
    assert!(!text.contains("P2P pairing approval decided"));
    assert!(
        !text
            .lines()
            .any(|line| line.contains("operation=\"join_offer\"") && line.contains("succeeded"))
    );
    assert_private(&text, offer.text(), "private-unused-code", &addr);
}

#[test]
fn denied_approval_never_releases_the_package_or_claims_success() {
    let capture = Capture::default();
    let dispatch = capture.dispatch();
    let node = node();
    let addr = node.addr();
    let (offer, code) = tracing::dispatcher::with_default(&dispatch, || {
        let offer = node
            .offer_with_code(
                VaultId::new_random(),
                Zeroizing::new(PACKAGE.to_vec()),
                TIMEOUT,
            )
            .expect("offer");
        let (entry, contact) = offer.typed().expect("typed offer");
        let typed = Zeroizing::new(format!("{entry}@{contact}"));
        let code = std::thread::scope(|scope| {
            let offerer = scope.spawn(|| {
                tracing::dispatcher::with_default(&dispatch, || node.wait_pairing(|_| false))
            });
            let joining = join_offer(&typed, &NodeConfig::default()).expect("hello");
            let code = joining.code();
            joining.confirm().expect("confirm");
            assert!(matches!(
                joining.wait_package(TIMEOUT),
                Err(Error::Pairing("denied on the other device"))
            ));
            assert!(matches!(
                offerer.join().expect("offerer thread"),
                Err(Error::Pairing(_))
            ));
            code
        });
        (offer, code)
    });
    node.shutdown();
    let text = capture.text();
    assert!(text.contains("outcome=\"denied\""));
    for operation in ["wait_pairing", "wait_package"] {
        assert_event(&text, operation, "P2P pairing operation failed");
        assert!(
            !text
                .lines()
                .any(|line| line.contains(&format!("operation=\"{operation}\""))
                    && line.contains("succeeded"))
        );
    }
    assert_private(&text, offer.text(), &code, &addr);
}

#[path = "pairing_diagnostics/typed.rs"]
mod typed;
