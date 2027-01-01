use std::io::{BufRead as _, BufReader, Write as _};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use rustls::client::WebPkiServerVerifier;
use rustls::crypto::SupportedKxGroup;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject as _;
use rustls::{
    ClientConnection, HandshakeKind, NamedGroup, ProtocolVersion, RootCertStore, StreamOwned,
};

use super::{CLIENT_ALL, Connect, setup};

#[test]
fn connect_uses_hybrid_tls_with_the_sdk_certificate_chain() -> anyhow::Result<()> {
    let s = setup();
    let clients = s.dir.path().join("clients");
    std::fs::write(&clients, CLIENT_ALL)?;
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sdk/python/tests/fixtures");
    let child = Command::new(env!("CARGO_BIN_EXE_rs-pass"))
        .args(["connect", "--listen", "127.0.0.1:0", "--token-file"])
        .arg(&s.token)
        .arg("--client-tokens")
        .arg(clients)
        .arg("--tls-cert")
        .arg(fixtures.join("test-server.pem"))
        .arg("--tls-key")
        .arg(fixtures.join("test-only-key.pem"))
        .env_remove("RS_PASS_SERVICE_TOKEN")
        .stderr(Stdio::piped())
        .spawn()?;
    let mut connect = Connect {
        child,
        addr: String::new(),
    };
    let stderr = connect.child.stderr.take().expect("piped stderr");
    // Keep the log pipe open while the child reports requests and refreshes.
    let mut log = BufReader::new(stderr).lines();
    for line in log.by_ref() {
        if let Some(addr) = line?.strip_prefix("listening on ") {
            addr.clone_into(&mut connect.addr);
            break;
        }
    }
    verify_listener(&connect.addr, &fixtures)
}

fn verify_listener(addr: &str, fixtures: &Path) -> anyhow::Result<()> {
    let mut config = rs_pass_tls::client()?;
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from_pem_file(fixtures.join("test-ca.pem"))?)?;
    let verifier = WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        config.crypto_provider().clone(),
    )
    .build()?;
    config.dangerous().set_certificate_verifier(verifier);
    let client = ClientConnection::new(Arc::new(config), "127.0.0.1".try_into()?)?;
    let tcp = TcpStream::connect(addr)?;
    tcp.set_read_timeout(Some(Duration::from_secs(3)))?;
    let mut tls = StreamOwned::new(client, tcp);
    write!(
        tls,
        "GET /v1/secrets/v/i/f HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    )?;
    let status = BufReader::new(&mut tls).lines().next().expect("response")?;
    assert!(status.starts_with("HTTP/1.1 401 "));
    assert_eq!(tls.conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(tls.conn.handshake_kind(), Some(HandshakeKind::Full));
    assert_eq!(
        tls.conn
            .negotiated_key_exchange_group()
            .map(SupportedKxGroup::name),
        Some(NamedGroup::X25519MLKEM768)
    );
    Ok(())
}
