use std::time::Duration;

use iroh::endpoint::{ConnectOptions, ConnectingError, ConnectionError, ZeroRttStatus};
use iroh::{EndpointAddr, RelayMode, TransportAddr};
use tokio::time::timeout;

use super::*;
use crate::typed_exchange::{INVITE_ALPN, TYPED_ALPN, binding};
use crate::{NodeConfig, PAIR_ALPN, SYNC_ALPN};

const PROTOCOLS: [&[u8]; 4] = [SYNC_ALPN, PAIR_ALPN, TYPED_ALPN, INVITE_ALPN];
const DEADLINE: Duration = Duration::from_secs(5);

fn direct() -> Builder {
    NodeConfig::default()
        .endpoint_builder(None)
        .expect("Direct configuration")
}

async fn bind(builder: Builder) -> Endpoint {
    builder
        .alpns(PROTOCOLS.map(<[u8]>::to_vec).into())
        .bind()
        .await
        .expect("loopback endpoint")
}

fn addr(server: &Endpoint) -> EndpointAddr {
    let sockets = server.bound_sockets();
    assert!(sockets.iter().all(|addr| addr.ip().is_loopback()));
    EndpointAddr::from_parts(server.id(), sockets.into_iter().map(TransportAddr::Ip))
}

async fn accept(server: &Endpoint) -> Result<Connection, ConnectingError> {
    server.accept().await.expect("incoming connection").await
}

type Connected = Result<Connection, ConnectingError>;

async fn handshake(
    client: &Endpoint,
    server: &Endpoint,
    alpn: &[u8],
    expected: EndpointAddr,
) -> (Connected, Connected) {
    timeout(DEADLINE, async {
        let connecting = client
            .connect_with_opts(expected, alpn, ConnectOptions::new())
            .await
            .expect("start dial")
            .into_0rtt()
            .expect_err("no client tickets, including after a prior connection");
        tokio::join!(connecting, accept(server))
    })
    .await
    .expect("handshake completed or explicitly refused")
}

fn check_group(conn: &Connection) {
    let tls = conn
        .handshake_data()
        .expect("completed handshake")
        .downcast::<HandshakeData>()
        .expect("rustls handshake");
    assert_eq!(
        tls.negotiated_key_exchange_group,
        Some(NamedGroup::X25519MLKEM768)
    );
}

// A response confirms that the client has received the server's post-handshake flight.
async fn round_trip(outgoing: &Connection, incoming: &Connection) {
    timeout(DEADLINE, async {
        let (mut send, mut receive) = outgoing.open_bi().await.expect("request stream");
        send.write_all(b"request").await.expect("request");
        send.finish().expect("finish request");
        let (mut reply, mut request) = incoming.accept_bi().await.expect("accept request");
        assert_eq!(request.read_to_end(7).await.expect("read"), b"request");
        reply.write_all(b"response").await.expect("response");
        reply.finish().expect("finish response");
        assert_eq!(receive.read_to_end(8).await.expect("read"), b"response");
    })
    .await
    .expect("stream credit after handshake");
}

#[tokio::test]
async fn each_protocol_authenticates_both_peers_and_gets_a_fresh_hybrid_channel() {
    let client = bind(direct()).await;
    let server = bind(direct()).await;
    let offerer = *server.id().as_bytes();
    let joiner = *client.id().as_bytes();
    for alpn in PROTOCOLS {
        let mut previous = None;
        for _ in 0..2 {
            let (out, incoming) = handshake(&client, &server, alpn, addr(&server)).await;
            let out = out.expect("outbound");
            let incoming = incoming.expect("inbound");
            assert_eq!(out.remote_id(), server.id());
            assert_eq!(incoming.remote_id(), client.id());
            for conn in [&out, &incoming] {
                assert_eq!(conn.alpn(), alpn);
                check_group(conn);
            }
            let channel = binding(&out, &offerer, &joiner).expect("client exporter");
            let peer = binding(&incoming, &offerer, &joiner).expect("server exporter");
            let reversed = binding(&incoming, &joiner, &offerer).expect("swapped IDs");
            assert!(channel == peer && channel != reversed);
            assert!(previous.as_ref().is_none_or(|old| old != &channel));
            previous = Some(channel);
            round_trip(&out, &incoming).await;
            out.close(0u32.into(), b"done");
        }
    }
    client.close().await;
    server.close().await;
}

#[tokio::test]
async fn classical_only_peers_fail_in_both_directions_even_with_matching_alpn() {
    let strict = bind(direct()).await;
    let legacy = bind(
        Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Disabled)
            .clear_ip_transports()
            .bind_addr("127.0.0.1:0")
            .expect("loopback"),
    )
    .await;
    for (client, server) in [(&strict, &legacy), (&legacy, &strict)] {
        for alpn in PROTOCOLS {
            // A failed Initial need not deliver a close packet to the dialer. Check
            // the listener's TLS error directly instead of accepting any timeout.
            let dial = client
                .connect_with_opts(addr(server), alpn, ConnectOptions::new())
                .await
                .expect("start dial");
            let refused = timeout(DEADLINE, accept(server))
                .await
                .expect("explicit refusal")
                .expect_err("no shared group");
            let ConnectingError::ConnectionError {
                source: ConnectionError::TransportError(error),
                ..
            } = refused
            else {
                panic!("expected QUIC transport error");
            };
            assert!(matches!(
                error
                    .crypto
                    .as_deref()
                    .and_then(|e| e.downcast_ref::<rustls::Error>()),
                Some(rustls::Error::PeerIncompatible(
                    rustls::PeerIncompatible::NoKxGroupsInCommon
                ))
            ));
            drop(dial);
        }
    }
    strict.close().await;
    legacy.close().await;
}

#[tokio::test]
async fn a_later_provider_override_cannot_silently_enable_classical_connections() {
    let misconfigured =
        || direct().crypto_provider(std::sync::Arc::new(rustls::crypto::ring::default_provider()));
    let client = bind(misconfigured()).await;
    let server = bind(misconfigured()).await;
    let (out, incoming) = handshake(&client, &server, SYNC_ALPN, addr(&server)).await;
    assert!(matches!(out, Err(ConnectingError::LocallyRejected { .. })));
    assert!(incoming.is_err());
    client.close().await;
    server.close().await;
}

#[tokio::test]
async fn a_hybrid_peer_cannot_answer_for_another_endpoint_id() {
    let client = bind(direct()).await;
    let server = bind(direct()).await;
    let mut expected = addr(&server);
    expected.id = iroh::SecretKey::from_bytes(&[19; 32]).public();
    let (out, incoming) = handshake(&client, &server, PAIR_ALPN, expected).await;
    assert!(out.is_err() && incoming.is_err());
    client.close().await;
    server.close().await;
}

#[tokio::test]
async fn the_https_relay_dial_offers_only_hybrid_key_exchange() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("local HTTPS relay");
    let config = NodeConfig {
        relay: crate::Relay::Url(format!(
            "https://{}",
            listener.local_addr().expect("address")
        )),
        ..NodeConfig::default()
    };
    let endpoint = bind(config.endpoint_builder(None).expect("relay configuration")).await;
    let (stream, _) = timeout(DEADLINE, listener.accept())
        .await
        .expect("relay dial")
        .expect("loopback connection");
    tokio::task::spawn_blocking(move || {
        let mut stream = stream.into_std().expect("TCP stream");
        stream.set_nonblocking(false).expect("blocking read");
        stream.set_read_timeout(Some(DEADLINE)).expect("timeout");
        let mut acceptor = rustls::server::Acceptor::default();
        loop {
            assert_ne!(acceptor.read_tls(&mut stream).expect("TLS record"), 0);
            if let Some(hello) = acceptor.accept().expect("valid ClientHello") {
                assert_eq!(
                    hello.client_hello().named_groups(),
                    Some([NamedGroup::X25519MLKEM768].as_slice())
                );
                break;
            }
        }
    })
    .await
    .expect("relay handshake");
    endpoint.close().await;
}

#[tokio::test]
async fn even_a_ticket_caching_peer_has_no_streams_before_the_hybrid_handshake() {
    let client = bind(direct().max_tls_tickets(8)).await;
    let server = bind(direct()).await;
    let (out, incoming) = handshake(&client, &server, PAIR_ALPN, addr(&server)).await;
    let out = out.expect("first dial");
    round_trip(&out, &incoming.expect("first accept")).await;
    out.close(0u32.into(), b"done");
    timeout(DEADLINE, async {
        let early = client
            .connect_with_opts(addr(&server), PAIR_ALPN, ConnectOptions::new())
            .await
            .expect("dial again")
            .into_0rtt()
            .expect("test client cached an iroh ticket");
        // The listener has not accepted this connection yet.
        assert!(
            n0_future::future::poll_once(early.open_bi())
                .await
                .is_none()
        );
        assert!(
            n0_future::future::poll_once(early.open_uni())
                .await
                .is_none()
        );
        assert!(early.max_datagram_size().is_none());
        let (result, incoming) = tokio::join!(early.handshake_completed(), accept(&server));
        let (ZeroRttStatus::Accepted(out) | ZeroRttStatus::Rejected(out)) = result.expect("dial");
        let incoming = incoming.expect("accept");
        check_group(&out);
        check_group(&incoming);
        round_trip(&out, &incoming).await;
    })
    .await
    .expect("ticketed reconnect");
    client.close().await;
    server.close().await;
}
