//! The local iroh endpoint: identity = device key, LAN discovery, optional relay.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::Builder;
use iroh::protocol::Router;
use iroh::{
    Endpoint, EndpointAddr, PublicKey, RelayMap, RelayMode, RelayUrl, SecretKey, TransportAddr,
};
use minicbor::{Decode, Encode};
use tokio::runtime::Runtime;

use crate::pairing::{PairHandler, Pending};
use crate::protocol::{LogSource, PAIR_ALPN, SYNC_ALPN, SyncHandler};
use crate::{Error, Result};

pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Addresses kept per observed peer (a few interfaces, IPv4 and IPv6).
const MAX_SEEN_ADDRS: usize = 8;

/// Direct addresses of peers seen on authenticated connections (endpoint id → addresses).
#[derive(Debug, Default)]
pub(crate) struct Seen(std::sync::Mutex<std::collections::BTreeMap<[u8; 32], Vec<String>>>);

impl Seen {
    /// Remember `addrs` (socket addresses; anything else is dropped) for `id`.
    pub(crate) fn record(&self, id: [u8; 32], addrs: impl IntoIterator<Item = String>) {
        let mut addrs: Vec<String> = addrs
            .into_iter()
            .filter(|a| a.parse::<SocketAddr>().is_ok())
            .collect();
        addrs.sort();
        addrs.dedup();
        addrs.truncate(MAX_SEEN_ADDRS);
        if addrs.is_empty() {
            return;
        }
        if let Ok(mut map) = self.0.lock() {
            map.insert(id, addrs);
        }
    }

    fn snapshot(&self) -> Vec<PeerAddr> {
        self.0.lock().map_or_else(
            |_| Vec::new(),
            |map| {
                map.iter()
                    .map(|(id, addrs)| PeerAddr {
                        id: *id,
                        addrs: addrs.clone(),
                        relay: None,
                    })
                    .collect()
            },
        )
    }
}

/// Relay servers for peers that cannot reach each other directly.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Relay {
    /// LAN and direct addresses only.
    #[default]
    Disabled,
    /// Self-hosted `iroh-relay`.
    Url(String),
    /// Public n0 relays (opt-in).
    N0,
}

#[derive(Debug, Clone, Default)]
pub struct NodeConfig {
    pub relay: Relay,
    /// Find peers on the local network (mDNS).
    pub mdns: bool,
    /// Sole UDP address to bind; default: all interfaces (`test-util`: loopback).
    pub bind: Option<SocketAddr>,
}

impl NodeConfig {
    pub(crate) fn endpoint_builder(&self, contact: Option<&PeerAddr>) -> Result<Builder> {
        let start = |e: &dyn std::fmt::Display| Error::Start(e.to_string());
        let relay = match &self.relay {
            Relay::Disabled => contact
                .and_then(PeerAddr::relay_url)
                .map_or(RelayMode::Disabled, |url| RelayMode::custom([url])),
            Relay::N0 => RelayMode::Default,
            Relay::Url(url) => {
                let url: RelayUrl = url.parse().map_err(|e| start(&e))?;
                RelayMode::Custom(RelayMap::from(url))
            }
        };
        let mut builder = crate::quic::builder()?.relay_mode(relay);
        let bind = self.bind.or_else(|| {
            cfg!(feature = "test-util").then(|| (std::net::Ipv4Addr::LOCALHOST, 0).into())
        });
        if let Some(addr) = bind {
            if cfg!(feature = "test-util") && !addr.ip().is_loopback() {
                return Err(Error::Start("test endpoints must bind to loopback".into()));
            }
            builder = builder
                .clear_ip_transports()
                .bind_addr(addr)
                .map_err(|e| start(&e))?;
        }
        Ok(builder)
    }
}

/// How to reach a peer: endpoint id (device key) plus last known addresses.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct PeerAddr {
    #[n(0)]
    #[cbor(with = "minicbor::bytes")]
    pub id: [u8; 32],
    #[n(1)]
    pub addrs: Vec<String>,
    #[n(2)]
    pub relay: Option<String>,
}

impl PeerAddr {
    fn relay_url(&self) -> Option<RelayUrl> {
        self.relay.as_deref().and_then(|url| url.parse().ok())
    }

    pub(crate) fn to_endpoint(&self) -> Result<EndpointAddr> {
        let id = PublicKey::from_bytes(&self.id).map_err(|_| Error::Protocol("bad endpoint id"))?;
        let mut addrs: Vec<TransportAddr> = self
            .addrs
            .iter()
            .filter_map(|a| a.parse::<SocketAddr>().ok())
            .map(TransportAddr::Ip)
            .collect();
        if let Some(url) = self.relay_url() {
            addrs.push(TransportAddr::Relay(url));
        }
        Ok(EndpointAddr::from_parts(id, addrs))
    }
}

/// Running endpoint serving the sync and pairing protocols.
#[derive(Debug)]
pub struct Node {
    runtime: Runtime,
    router: Router,
    pub(crate) pending: Arc<Pending>,
    seen: Arc<Seen>,
    relay: Option<String>,
}

impl Node {
    /// Start with `seed` as identity (`SigningKey::transport_seed` of the device key).
    ///
    /// # Errors
    /// [`Error::Start`].
    pub fn start(seed: &[u8; 32], config: &NodeConfig, source: Arc<dyn LogSource>) -> Result<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|e| Error::Start(e.to_string()))?;
        let pending = Arc::new(Pending::default());
        let observed = Arc::new(Seen::default());
        let router = runtime.block_on(build(
            seed,
            config,
            source,
            Arc::clone(&pending),
            Arc::clone(&observed),
        ))?;
        let relay = match &config.relay {
            Relay::Url(u) => Some(u.clone()),
            Relay::Disabled | Relay::N0 => None,
        };
        Ok(Self {
            runtime,
            router,
            pending,
            seen: observed,
            relay,
        })
    }

    /// Direct addresses of peers that reached this endpoint: certified devices that sent an
    /// allowed sync request, and a paired device's own endpoint as it reported it. The caller
    /// keeps those of devices it trusts in its address book.
    #[must_use]
    pub fn observed_peers(&self) -> Vec<PeerAddr> {
        self.seen.snapshot()
    }

    pub(crate) fn endpoint(&self) -> &Endpoint {
        self.router.endpoint()
    }

    pub(crate) fn block_on<F: std::future::Future>(&self, f: F) -> F::Output {
        self.runtime.block_on(f)
    }

    /// Own endpoint id (= device public key).
    #[must_use]
    pub fn id(&self) -> [u8; 32] {
        *self.endpoint().id().as_bytes()
    }

    /// Own id with the addresses peers can dial now (loopback for wildcard binds).
    #[must_use]
    pub fn addr(&self) -> PeerAddr {
        let endpoint_addr = self.endpoint().addr();
        let mut addrs: Vec<String> = endpoint_addr.ip_addrs().map(ToString::to_string).collect();
        for mut socket in self.endpoint().bound_sockets() {
            if socket.ip().is_unspecified() {
                socket.set_ip(std::net::Ipv4Addr::LOCALHOST.into());
            }
            addrs.push(socket.to_string());
        }
        addrs.sort();
        addrs.dedup();
        PeerAddr {
            id: self.id(),
            addrs,
            relay: endpoint_addr
                .relay_urls()
                .next()
                .map(ToString::to_string)
                .or_else(|| self.relay.clone()),
        }
    }

    /// Stop serving; open connections close.
    pub fn shutdown(self) {
        let Self {
            runtime, router, ..
        } = self;
        runtime.block_on(async {
            let _ = router.shutdown().await;
        });
    }
}

async fn build(
    seed: &[u8; 32],
    config: &NodeConfig,
    source: Arc<dyn LogSource>,
    pending: Arc<Pending>,
    observed: Arc<Seen>,
) -> Result<Router> {
    let start = |e: &dyn std::fmt::Display| Error::Start(e.to_string());
    let mut builder = config
        .endpoint_builder(None)?
        .secret_key(SecretKey::from_bytes(seed));
    if config.mdns && !cfg!(feature = "test-util") && crate::lan_discovery_supported() {
        builder = builder.address_lookup(iroh_mdns_address_lookup::MdnsAddressLookup::builder());
    }
    let endpoint = builder.bind().await.map_err(|e| start(&e))?;
    let me = *endpoint.id().as_bytes();
    Ok(Router::builder(endpoint)
        .accept(SYNC_ALPN, SyncHandler::new(source, Arc::clone(&observed)))
        .accept(
            crate::typed_exchange::TYPED_ALPN,
            crate::typed_exchange::TypedHandler::new(Arc::clone(&pending), me, false),
        )
        .accept(
            crate::typed_exchange::INVITE_ALPN,
            crate::typed_exchange::TypedHandler::new(Arc::clone(&pending), me, true),
        )
        .accept(PAIR_ALPN, PairHandler::new(pending, me, observed))
        .spawn())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_endpoints_bind_only_loopback_without_an_ipv6_wildcard() -> Result<()> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            for bind in [None, Some((std::net::Ipv4Addr::LOCALHOST, 0).into())] {
                let endpoint = NodeConfig {
                    bind,
                    ..NodeConfig::default()
                }
                .endpoint_builder(None)?
                .bind()
                .await
                .expect("loopback endpoint");
                let sockets = endpoint.bound_sockets();
                assert_eq!(sockets.len(), 1, "no default IPv6 listener: {sockets:?}");
                assert!(sockets.iter().all(|socket| socket.ip().is_loopback()));
                endpoint.close().await;
            }
            Ok(())
        })
    }
}
