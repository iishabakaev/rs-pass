//! `rs-pass-server healthcheck`: `GET /v1/health` on the local listener, for container
//! health checks (distroless images have no curl).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use rs_pass_server::{Config, Failure};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};

/// # Errors
/// Server unreachable or not healthy.
pub(crate) fn run(config: &Config) -> anyhow::Result<()> {
    if config.tls_cert.is_some() != config.tls_key.is_some() {
        return Err(Failure::TlsConfiguration.into());
    }
    let tls = config.tls_cert.is_some();
    let url = format!(
        "{}://{}/v1/health",
        if tls { "https" } else { "http" },
        local(config.listen)
    );
    // The listener is local: never through `HTTP(S)_PROXY`, which need not route back to it.
    let client = reqwest::blocking::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .tls_backend_preconfigured(client_tls().map_err(|_| Failure::HealthClient)?)
        .timeout(Duration::from_secs(5))
        .build()
        .map_err(|_| Failure::HealthClient)?;
    let response = client
        .get(&url)
        .send()
        .map_err(|_| Failure::HealthRequest)?;
    if !response.status().is_success() {
        return Err(Failure::HealthStatus(response.status()).into());
    }
    Ok(())
}

/// Wildcard listen address → loopback of the same family.
fn local(listen: SocketAddr) -> SocketAddr {
    let ip = match listen.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    SocketAddr::new(ip, listen.port())
}

fn client_tls() -> anyhow::Result<rustls::ClientConfig> {
    let mut tls = rs_pass_tls::client()?;
    let schemes = tls.crypto_provider().signature_verification_algorithms;
    tls.dangerous()
        .set_certificate_verifier(Arc::new(LivenessOnly(schemes)));
    Ok(tls)
}

/// Accepts any certificate: the check only asks the local process whether it answers;
/// nothing secret is sent and the certificate may name a public host, not loopback.
#[derive(Debug)]
struct LivenessOnly(WebPkiSupportedAlgorithms);

impl ServerCertVerifier for LivenessOnly {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_schemes()
    }
}
