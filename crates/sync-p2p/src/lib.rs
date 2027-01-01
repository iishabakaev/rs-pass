//! P2P sync over iroh (`docs/tech/sync.md` § P2P transport): certified devices pull each
//! other's device logs; pairing hands a new device the join file and Secret Key.
//! Blocking facade over an own tokio runtime: call from a plain thread or `spawn_blocking`.

// `test-util` shortens timeouts and confines direct test networking to loopback.
#[cfg(all(feature = "test-util", not(debug_assertions)))]
compile_error!("feature `test-util` restricts networking and shortens timeouts; debug builds only");

mod discovery;
mod node;
mod pairing;
mod pairing_log;
mod protocol;
mod quic;
mod transport;
mod transport_log;
mod typed_code;
mod typed_exchange;

pub use discovery::lan_discovery_supported;
#[cfg(target_os = "ios")]
pub use discovery::set_ios_multicast_enabled;
pub use node::{Node, NodeConfig, PeerAddr, Relay};
pub use pairing::{
    Joining, Offer, join_invitation, join_offer, validate_invitation, validate_offer,
};
pub use protocol::{LogSource, PAIR_ALPN, SYNC_ALPN};
pub use transport::PeerTransport;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Endpoint could not start (bind, address lookup, runtime).
    #[error("cannot start P2P endpoint: {0}")]
    Start(String),
    /// Peer unreachable or the connection broke.
    #[error("peer connection: {0}")]
    Connect(String),
    /// Peer answered something this protocol does not allow.
    #[error("peer protocol: {0}")]
    Protocol(&'static str),
    /// Offer malformed, expired, used, or denied; wrong proof.
    #[error("pairing: {0}")]
    Pairing(&'static str),
    /// The typed offer needs its public routing information.
    #[error("enter the public peer contact from the offering device")]
    PeerContactRequired,
    #[error("timed out")]
    Timeout,
    #[error(transparent)]
    Proto(#[from] rs_pass_sync_proto::Error),
    #[error(transparent)]
    Crypto(#[from] rs_pass_crypto::Error),
}

pub type Result<T, E = Error> = core::result::Result<T, E>;
