//! TLS policy for native connections. Never change the process provider used by other transports.

#![forbid(unsafe_code)]

use std::path::Path;
use std::sync::Arc;

use rustls::crypto::{CryptoProvider, SupportedKxGroup, ring};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, NamedGroup, ServerConfig, version};
use rustls_platform_verifier::BuilderVerifierExt as _;

/// Configuration failure. Never include private key material, paths or certificate parser output.
#[derive(Debug, thiserror::Error)]
#[error("cannot configure TLS")]
pub struct Error;

fn hybrid() -> Result<&'static dyn SupportedKxGroup, Error> {
    rustls_pure::provider()
        .kx_groups
        .into_iter()
        .find(|group| group.name() == NamedGroup::X25519MLKEM768)
        .ok_or(Error)
}

/// TLS 1.3 with a single hybrid group. QUIC supplies its own peer identity verification.
///
/// # Errors
/// The hybrid group is unavailable.
pub fn hybrid_provider() -> Result<Arc<CryptoProvider>, Error> {
    // Rustls sends the standalone X25519 component only if it is also in kx_groups.
    let mut provider = CryptoProvider {
        kx_groups: vec![hybrid()?],
        ..ring::default_provider()
    };
    // iroh also uses this provider for HTTPS, with rustls's default protocol versions.
    provider
        .cipher_suites
        .retain(|suite| suite.tls13().is_some());
    Ok(Arc::new(provider))
}

/// Sync and database connections require a fresh hybrid handshake and platform trust.
///
/// # Errors
/// The hybrid group or platform verifier is unavailable.
pub fn client() -> Result<ClientConfig, Error> {
    let mut tls = ClientConfig::builder_with_provider(hybrid_provider()?)
        .with_protocol_versions(&[&version::TLS13])
        .map_err(|_| Error)?
        .with_platform_verifier()
        .map_err(|_| Error)?
        .with_no_client_auth();
    tls.resumption = rustls::client::Resumption::disabled();
    tls.enable_early_data = false;
    Ok(tls)
}

/// Public websites and breach checks may select classical TLS. Never use for rs-pass services.
///
/// # Errors
/// The hybrid group or platform verifier is unavailable.
pub fn public_web_client() -> Result<ClientConfig, Error> {
    let mut provider = ring::default_provider();
    provider.kx_groups.insert(0, hybrid()?);
    Ok(ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|_| Error)?
        .with_platform_verifier()
        .map_err(|_| Error)?
        .with_no_client_auth())
}

/// Serve sync or Connect over hybrid HTTPS using a PEM certificate chain and key.
///
/// # Errors
/// The identity cannot be loaded or hybrid TLS cannot be configured.
pub fn https_server(cert: &Path, key: &Path) -> Result<ServerConfig, Error> {
    let chain = CertificateDer::pem_file_iter(cert)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(|_| Error)?;
    let key = PrivateKeyDer::from_pem_file(key).map_err(|_| Error)?;
    let mut tls = ServerConfig::builder_with_provider(hybrid_provider()?)
        .with_protocol_versions(&[&version::TLS13])
        .map_err(|_| Error)?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(|_| Error)?;
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    tls.send_tls13_tickets = 0;
    tls.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    tls.max_early_data_size = 0;
    Ok(tls)
}
