//! Exchange real TLS records without installing a test CA or using the network.

use std::sync::Arc;

use rustls::client::WebPkiServerVerifier;
use rustls::crypto::{SupportedKxGroup, ring};
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::{
    ClientConfig, ClientConnection, HandshakeKind, NamedGroup, ProtocolVersion, RootCertStore,
    ServerConfig, ServerConnection, version,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct Endpoints {
    strict: Arc<ServerConfig>,
    classical: Arc<ServerConfig>,
    roots: Arc<RootCertStore>,
}

impl Endpoints {
    fn new() -> TestResult<Self> {
        let identity = rcgen::generate_simple_self_signed(["localhost".into()])?;
        let dir = tempfile::tempdir()?;
        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        std::fs::write(&cert, identity.cert.pem())?;
        std::fs::write(&key, identity.signing_key.serialize_pem())?;
        let strict = rs_pass_tls::https_server(&cert, &key)?;
        let mut roots = RootCertStore::empty();
        roots.add(identity.cert.der().clone())?;
        let classical = ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
            .with_protocol_versions(&[&version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(
                vec![identity.cert.der().clone()],
                PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der()).into(),
            )?;
        Ok(Self {
            strict: Arc::new(strict),
            classical: Arc::new(classical),
            roots: Arc::new(roots),
        })
    }

    fn trust(&self, mut client: ClientConfig) -> TestResult<Arc<ClientConfig>> {
        let verifier = WebPkiServerVerifier::builder_with_provider(
            self.roots.clone(),
            client.crypto_provider().clone(),
        )
        .build()?;
        client.dangerous().set_certificate_verifier(verifier);
        Ok(Arc::new(client))
    }
}

fn handshake(
    client: &Arc<ClientConfig>,
    server: &Arc<ServerConfig>,
) -> TestResult<(ClientConnection, ServerConnection)> {
    let mut client = ClientConnection::new(client.clone(), "localhost".try_into()?)?;
    let mut server = ServerConnection::new(server.clone())?;
    for _ in 0..10 {
        if !client.wants_write() && !server.wants_write() {
            assert!(!client.is_handshaking() && !server.is_handshaking());
            return Ok((client, server));
        }
        let mut wire = Vec::new();
        client.write_tls(&mut wire)?;
        if !wire.is_empty() {
            server.read_tls(&mut wire.as_slice())?;
            server.process_new_packets()?;
        }
        wire.clear();
        server.write_tls(&mut wire)?;
        if !wire.is_empty() {
            client.read_tls(&mut wire.as_slice())?;
            client.process_new_packets()?;
        }
    }
    Err("TLS handshake stalled".into())
}

#[test]
fn fresh_hybrid_handshake_on_reconnect_even_when_peer_issues_tickets() -> TestResult {
    let peers = Endpoints::new()?;
    let client = peers.trust(rs_pass_tls::client()?)?;
    let mut tickets = peers.strict.as_ref().clone();
    tickets.session_storage = rustls::server::ServerSessionMemoryCache::new(8);
    tickets.send_tls13_tickets = 1;
    let tickets = Arc::new(tickets);
    for (peer, count) in [(&peers.strict, 0), (&tickets, 1), (&tickets, 1)] {
        let (connected, accepted) = handshake(&client, peer)?;
        assert_eq!(connected.tls13_tickets_received(), count);
        for state in [&**connected, &**accepted] {
            assert_eq!(state.protocol_version(), Some(ProtocolVersion::TLSv1_3));
            assert_eq!(state.handshake_kind(), Some(HandshakeKind::Full));
            assert_eq!(
                state
                    .negotiated_key_exchange_group()
                    .map(SupportedKxGroup::name),
                Some(NamedGroup::X25519MLKEM768)
            );
        }
    }
    Ok(())
}

#[test]
fn only_the_public_web_profile_accepts_a_classical_peer() -> TestResult {
    let peers = Endpoints::new()?;
    let classical = ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_protocol_versions(&[&version::TLS13])?
        .with_root_certificates(peers.roots.clone())
        .with_no_client_auth();
    let strict = peers.trust(rs_pass_tls::client()?)?;
    let web = peers.trust(rs_pass_tls::public_web_client()?)?;
    let classical = Arc::new(classical);
    handshake(&classical, &peers.classical)?;
    handshake(&web, &peers.classical)?;
    handshake(&web, &peers.strict)?;
    for (client, server) in [(&strict, &peers.classical), (&classical, &peers.strict)] {
        let failure = handshake(client, server).expect_err("classical TLS must be rejected");
        assert!(matches!(
            failure.downcast_ref::<rustls::Error>(),
            Some(rustls::Error::PeerIncompatible(
                rustls::PeerIncompatible::NoKxGroupsInCommon
            ))
        ));
    }
    Ok(())
}
