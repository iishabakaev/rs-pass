//! P2P mode: attach, allowed devices, serving the stored logs, pairing
//! (`docs/tech/sync.md` § P2P transport).

mod account_pairing;
mod join;
mod round;
mod source;
pub use account_pairing::{AccountPairing, PairedCertificate, PairingVault};
pub use round::{P2pFetched, P2pRound};
pub use source::VaultSource;

use std::collections::HashSet;
use std::sync::Arc;

use minicbor::{Decode, Encode};
use rs_pass_sync_p2p::{LogSource, Node, NodeConfig, PeerAddr, Relay};
use rs_pass_sync_proto::DeviceCert;

use crate::store::set_meta;
use crate::sync::P2P;
use crate::{Error, Result, Vault};

const PEERS: &str = "p2p.peers";

/// How this vault reaches peers.
#[derive(Debug, Clone, PartialEq, Eq, Default, Encode, Decode)]
#[cbor(map)]
pub struct P2pSettings {
    /// `None`: no relay; `"n0"`: public n0 relays; else a self-hosted `iroh-relay` URL.
    #[n(0)]
    pub relay: Option<String>,
    /// Find peers on the local network (mDNS), where this build supports multicast.
    #[n(1)]
    pub mdns: bool,
}

impl P2pSettings {
    #[must_use]
    pub fn node_config(&self) -> NodeConfig {
        NodeConfig {
            relay: match self.relay.as_deref() {
                None => Relay::Disabled,
                Some("n0") => Relay::N0,
                Some(url) => Relay::Url(url.to_owned()),
            },
            mdns: self.mdns,
            bind: None,
        }
    }
}

fn cbor<T: Encode<()>>(v: &T) -> Result<Vec<u8>> {
    minicbor::to_vec(v).map_err(|_| Error::Format)
}

impl Vault {
    /// Add or update Direct sync (`docs/product/sync.md` § M9).
    ///
    /// # Errors
    /// Storage, source verification or configuration conflict errors.
    pub fn sync_attach_p2p(&mut self, settings: &P2pSettings) -> Result<()> {
        let generation = self.sync_generation()?;
        let additional = !self.p2p_mode()? && self.syncs()?;
        if additional {
            self.prepare_second_transport()?;
        }
        self.store_join_if_missing()?;
        self.configure_transport(
            crate::SyncMethod::Direct,
            &cbor(settings)?,
            additional,
            generation,
        )
    }

    /// P2P settings, if this vault syncs with peers.
    ///
    /// # Errors
    /// Storage errors.
    pub fn sync_p2p(&self) -> Result<Option<P2pSettings>> {
        self.store
            .meta::<Vec<u8>>(P2P)?
            .map(|b| minicbor::decode(&b).map_err(|_| Error::Format))
            .transpose()
    }

    /// Address book: peers dialled by endpoint id with their last known addresses.
    ///
    /// # Errors
    /// Storage errors.
    pub fn p2p_peers(&self) -> Result<Vec<PeerAddr>> {
        Ok(match self.store.meta::<Vec<u8>>(PEERS)? {
            Some(b) => minicbor::decode(&b).map_err(|_| Error::Format)?,
            None => Vec::new(),
        })
    }

    /// Add or update a peer address (from pairing or typed in).
    ///
    /// # Errors
    /// Storage errors.
    pub fn add_p2p_peer(&mut self, peer: PeerAddr) -> Result<()> {
        let mut book = self.p2p_peers()?;
        book.retain(|p| p.id != peer.id);
        book.push(peer);
        set_meta(self.store.conn(), PEERS, &cbor(&book)?)
    }

    /// Keep the addresses `node` saw for devices of this vault that may sync (they dialled in,
    /// or a paired device reported its endpoint), so they can be dialled back without LAN
    /// discovery or a relay. Others are ignored.
    ///
    /// # Errors
    /// Storage errors.
    pub fn remember_observed_peers(&mut self, observed: &[PeerAddr]) -> Result<()> {
        let allowed = self.p2p_allowed()?;
        let mut book = self.p2p_peers()?;
        let mut changed = false;
        for peer in observed.iter().filter(|p| allowed.contains(&p.id)) {
            match book.iter_mut().find(|p| p.id == peer.id) {
                Some(known) if known.addrs == peer.addrs => {}
                Some(known) => {
                    known.addrs.clone_from(&peer.addrs);
                    changed = true;
                }
                None => {
                    book.push(peer.clone());
                    changed = true;
                }
            }
        }
        if changed {
            set_meta(self.store.conn(), PEERS, &cbor(&book)?)?;
        }
        Ok(())
    }

    /// Endpoint ids (device keys) of the vault's other devices that may sync: certified, not
    /// revoked, not of a removed member, not bounded (old key after a rekey).
    ///
    /// # Errors
    /// Storage errors.
    pub fn p2p_allowed(&self) -> Result<HashSet<[u8; 32]>> {
        let revoked = self.revocations()?;
        let roster = self.roster()?;
        let mut out = HashSet::new();
        for row in self.store.devices()? {
            let Ok(cert) = DeviceCert::from_cbor(&row.cert) else {
                continue;
            };
            if cert.device_id == self.author.device || revoked.contains_key(&cert.device_id) {
                continue;
            }
            let ok = match &roster {
                Some(r) => {
                    use rs_pass_sync_proto::Authority as _;
                    r.certify(&cert).is_ok() && r.frame_bound(&cert).is_none()
                }
                None => cert.verify(self.user.signing()).is_ok(),
            };
            if ok {
                out.insert(cert.device_key.to_bytes());
            }
        }
        Ok(out)
    }

    /// Peers to dial: allowed devices, with addresses from the address book where known.
    pub(crate) fn dial_list(&self) -> Result<Vec<PeerAddr>> {
        let book = self.p2p_peers()?;
        let relay = self.sync_p2p()?.and_then(|s| s.relay).filter(|r| r != "n0");
        let mut out: Vec<PeerAddr> = self
            .p2p_allowed()?
            .into_iter()
            .map(|id| {
                book.iter()
                    .find(|p| p.id == id)
                    .cloned()
                    .unwrap_or(PeerAddr {
                        id,
                        addrs: Vec::new(),
                        relay: relay.clone(),
                    })
            })
            .collect();
        // Address-book entries not yet known as devices (the offering device right after a
        // pairing): dialled too; the handshake proves the key, the first pull its certificate.
        let known: HashSet<[u8; 32]> = self
            .store
            .devices()?
            .iter()
            .map(|r| r.verifying_key)
            .collect();
        out.extend(book.into_iter().filter(|p| !known.contains(&p.id)));
        out.sort_by_key(|p| p.id);
        Ok(out)
    }

    /// Start this device's endpoint (identity = device key) serving `source`.
    ///
    /// # Errors
    /// [`Error::NotAttached`] unless in P2P mode; endpoint errors.
    pub fn start_p2p_node(&self, source: &Arc<VaultSource>) -> Result<Node> {
        let settings = self.sync_p2p()?.ok_or(Error::NotAttached)?;
        source.serve(self)?;
        let seed = self.keys.device.transport_seed();
        let source: Arc<dyn LogSource> = Arc::clone(source) as Arc<dyn LogSource>;
        Ok(Node::start(&seed, &settings.node_config(), source)?)
    }

    /// This device's endpoint id for P2P (its device public key).
    #[must_use]
    pub fn p2p_id(&self) -> [u8; 32] {
        self.keys.device.verifying_key().to_bytes()
    }
}
