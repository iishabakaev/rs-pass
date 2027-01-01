//! HTTPS plumbing: CBOR bodies, bearer token, server error codes.

use std::io::Read as _;
use std::time::Duration;

use reqwest::StatusCode;
use reqwest::blocking::{Client, ClientBuilder, RequestBuilder, Response};
use rs_pass_sync_proto::server::{self as wire, ErrorBody, ErrorCode};
use url::Url;

use crate::{Error, Result};

/// Base URL of the server API, ending in `/`; plain `http` only for loopback hosts.
pub(super) fn api_base(server: &str) -> Result<Url> {
    let mut url = Url::parse(server).map_err(|_| Error::ServerUrl)?;
    let allowed = match url.scheme() {
        "https" => url.host().is_some(),
        "http" => loopback(&url),
        _ => false,
    };
    if !allowed
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(Error::ServerUrl);
    }
    if !url.path().ends_with('/') {
        let path = format!("{}/", url.path());
        url.set_path(&path);
    }
    url.join(wire::API_PREFIX.trim_start_matches('/'))
        .and_then(|u| Url::parse(&format!("{u}/")))
        .map_err(|_| Error::ServerUrl)
}

fn loopback(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Domain(d)) => d == "localhost",
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// A dead or blackholed server fails fast instead of holding the caller.
pub(super) const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Whole request; log reads and pushes (up to 32 MiB) get [`TRANSFER_TIMEOUT`].
pub(super) const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
pub(super) const TRANSFER_TIMEOUT: Duration = Duration::from_secs(120);

/// Client for the server at `api`, to `build`. A loopback server is reached directly, never through
/// `HTTP(S)_PROXY`: a proxy need not route back to this machine's loopback.
pub(super) fn builder(api: &Url) -> Result<ClientBuilder> {
    let tls = rs_pass_tls::client().map_err(|_| Error::TlsSetup)?;
    let builder = Client::builder()
        .tls_backend_preconfigured(tls)
        .redirect(reqwest::redirect::Policy::none())
        .https_only(api.scheme() == "https")
        .user_agent(concat!("rs-pass/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT);
    Ok(if api.host_str() == Some("localhost") {
        // Keep the HTTP exception local even with a non-standard system resolver.
        builder.no_proxy().resolve_to_addrs(
            "localhost",
            &[
                (std::net::Ipv4Addr::LOCALHOST, 0).into(),
                (std::net::Ipv6Addr::LOCALHOST, 0).into(),
            ],
        )
    } else if loopback(api) {
        builder.no_proxy()
    } else {
        builder
    })
}

pub(super) fn cbor<T: minicbor::Encode<()>>(
    request: RequestBuilder,
    body: &T,
) -> Result<RequestBuilder> {
    Ok(request
        .header(reqwest::header::CONTENT_TYPE, wire::CONTENT_TYPE)
        .body(wire::encode(body)?))
}

/// Send; a non-success status becomes [`Error::Server`] (or `Unauthorized` / `Revoked`).
pub(super) fn send(op: &'static str, request: RequestBuilder) -> Result<Response> {
    let response = request.send().map_err(|e| Error::Http {
        op,
        reason: e.without_url().to_string(),
    })?;
    if response.status().is_success() {
        return Ok(response);
    }
    let status = response.status();
    let mut body = Vec::with_capacity(512);
    let error = response
        .take(512)
        .read_to_end(&mut body)
        .ok()
        .and_then(|_| wire::decode::<ErrorBody>(&body).ok());
    Err(match (status, error) {
        (StatusCode::UNAUTHORIZED, _) => Error::Unauthorized,
        (
            _,
            Some(ErrorBody {
                code: ErrorCode::Revoked,
                ..
            }),
        ) => Error::Revoked,
        (
            _,
            Some(ErrorBody {
                code: ErrorCode::Diverged,
                head: Some(head),
            }),
        ) => Error::ServerDiverged(head.into()),
        (_, error) => Error::Server {
            op,
            status: status.as_u16(),
            code: error.map(|e| e.code),
        },
    })
}

/// Response body, decoded.
pub(super) fn decode<T: for<'b> minicbor::Decode<'b, ()>>(
    op: &'static str,
    response: Response,
) -> Result<T> {
    let bytes = response.bytes().map_err(|e| Error::Http {
        op,
        reason: e.without_url().to_string(),
    })?;
    Ok(wire::decode(&bytes)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sync_offers_only_hybrid_key_exchange() -> std::result::Result<(), Box<dyn std::error::Error>>
    {
        use crate::{ServerTransport, Transport as _};
        use rs_pass_model::VaultId;
        use rustls::{NamedGroup, server::Acceptor};

        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let url = format!("https://{}", listener.local_addr()?);
        let transport = ServerTransport::open(&url, VaultId::new_random())?;
        let peer = std::thread::spawn(move || -> std::io::Result<()> {
            let (mut stream, _) = listener.accept()?;
            stream.set_read_timeout(Some(Duration::from_secs(3)))?;
            let mut acceptor = Acceptor::default();
            while acceptor.read_tls(&mut stream)? != 0 {
                if let Some(hello) = acceptor.accept().expect("valid ClientHello") {
                    assert_eq!(
                        hello.client_hello().named_groups(),
                        Some([NamedGroup::X25519MLKEM768].as_slice())
                    );
                    return Ok(());
                }
            }
            Err(std::io::ErrorKind::UnexpectedEof.into())
        });
        assert!(matches!(transport.read_join(), Err(Error::Http { .. })));
        peer.join().expect("TLS peer")?;
        Ok(())
    }

    fn serve_join(
        listener: &std::net::TcpListener,
        mut connection: rustls::ServerConnection,
        expect_success: bool,
    ) -> std::io::Result<()> {
        use std::io::{BufRead as _, BufReader, Write as _};

        use rustls::crypto::SupportedKxGroup;
        use rustls::{HandshakeKind, NamedGroup, ProtocolVersion, StreamOwned};

        let (mut tcp, _) = listener.accept()?;
        tcp.set_read_timeout(Some(Duration::from_secs(3)))?;
        let handshake = connection.complete_io(&mut tcp);
        if !expect_success {
            assert!(handshake.is_err() && connection.is_handshaking());
            return Ok(());
        }
        handshake?;
        assert_eq!(
            connection.protocol_version(),
            Some(ProtocolVersion::TLSv1_3)
        );
        assert_eq!(connection.handshake_kind(), Some(HandshakeKind::Full));
        assert_eq!(
            connection
                .negotiated_key_exchange_group()
                .map(SupportedKxGroup::name),
            Some(NamedGroup::X25519MLKEM768)
        );
        let mut tls = StreamOwned::new(connection, tcp);
        for line in BufReader::new(&mut tls).lines() {
            if line?.is_empty() {
                break;
            }
        }
        write!(tls, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
    }

    #[test]
    fn https_join_requires_a_matching_certificate_and_hybrid_handshake()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use std::path::Path;
        use std::sync::Arc;

        use crate::{ServerTransport, Transport as _};
        use rs_pass_model::VaultId;
        use rustls::client::WebPkiServerVerifier;
        use rustls::pki_types::{CertificateDer, pem::PemObject as _};
        use rustls::{RootCertStore, ServerConnection};

        let fixtures =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sdk/python/tests/fixtures");
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from_pem_file(fixtures.join("test-ca.pem"))?)?;
        let mut config = rs_pass_tls::client()?;
        let verifier = WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            config.crypto_provider().clone(),
        )
        .build()?;
        config.dangerous().set_certificate_verifier(verifier);

        for (cert, trust_test_ca, expect_success) in [
            ("test-server.pem", true, true),
            ("test-server.pem", false, false),
            ("test-wrong-host.pem", true, false),
        ] {
            let server = rs_pass_tls::https_server(
                &fixtures.join(cert),
                &fixtures.join("test-only-key.pem"),
            )?;
            let connection = ServerConnection::new(Arc::new(server))?;
            let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
            let url = format!("https://{}", listener.local_addr()?);
            let vault = VaultId::new_random();
            let transport = if trust_test_ca {
                ServerTransport::open_with(&url, vault, |builder| {
                    builder.tls_backend_preconfigured(config.clone())
                })?
            } else {
                ServerTransport::open(&url, vault)?
            };
            let peer =
                std::thread::spawn(move || serve_join(&listener, connection, expect_success));
            let response = transport.read_join();
            peer.join().expect("TLS peer")?;
            if expect_success {
                assert!(response?.is_none());
            } else {
                assert!(matches!(response, Err(Error::Http { .. })));
            }
        }
        Ok(())
    }

    #[test]
    fn sync_never_forwards_a_registration_on_redirect()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use std::io::{BufRead as _, BufReader, Write as _};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")?;
        let api = api_base(&format!(
            "http://localhost:{}",
            listener.local_addr()?.port()
        ))?;
        let target = TcpListener::bind("127.0.0.1:0")?;
        target.set_nonblocking(true)?;
        let addr = target.local_addr()?;
        let peer = std::thread::spawn(move || -> std::io::Result<()> {
            let (mut stream, _) = listener.accept()?;
            for line in BufReader::new(&stream).lines() {
                if line?.is_empty() {
                    break;
                }
            }
            write!(
                stream,
                "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://{addr}/\r\nContent-Length: 0\r\n\r\n"
            )
        });
        let request = builder(&api)?
            .timeout(Duration::from_secs(2))
            .build()?
            .put(api)
            .header(wire::REGISTRATION_HEADER, "test-only");
        assert!(matches!(
            send("register", request),
            Err(Error::Server { status: 307, .. })
        ));
        peer.join().expect("redirect peer")?;
        assert_eq!(
            target.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        Ok(())
    }

    #[test]
    fn base_urls() -> Result<()> {
        assert_eq!(
            api_base("https://sync.example.org")?.as_str(),
            "https://sync.example.org/v1/"
        );
        assert_eq!(
            api_base("https://h.example/rs-pass")?.as_str(),
            "https://h.example/rs-pass/v1/"
        );
        assert_eq!(
            api_base("http://127.0.0.1:8080/")?.as_str(),
            "http://127.0.0.1:8080/v1/"
        );
        assert!(api_base("http://sync.example.org").is_err());
        assert!(api_base("ftp://sync.example.org").is_err());
        assert!(api_base("https://h.example/?token=1").is_err());
        assert!(api_base("https://user:example@h.example/prefix").is_err());
        assert_eq!(
            api_base("https://h.example/team/one%20two/")?.path(),
            "/team/one%20two/v1/"
        );
        Ok(())
    }
}
