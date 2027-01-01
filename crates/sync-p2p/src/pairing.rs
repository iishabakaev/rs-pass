//! `rs-pass/pair/1`: hand a new device the vault's join material over a channel keyed by the
//! one-time secret of an offer; both screens show a code (`docs/tech/sync.md` § P2P transport).

use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use base32ct::{Base32Unpadded, Encoding};
use iroh::Endpoint;
use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler};
use minicbor::{Decode, Encode};
use rs_pass_crypto::{Pairing, PairingSecret, PakeRegistration};
use rs_pass_model::VaultId;
use secrecy::ExposeSecret;
use zeroize::{Zeroize, Zeroizing};

use crate::node::{CONNECT_TIMEOUT, Node, NodeConfig, PeerAddr};
use crate::protocol::{PAIR_ALPN, decode, encode};
use crate::{Error, Result};

mod admission;
mod invitation;
use admission::{TYPED_ATTEMPTS, TypedOffer};
pub use invitation::{join_invitation, validate_invitation};

const PREFIX: &str = "rspair1-";
const POLL: Duration = Duration::from_millis(300);

#[derive(Encode, Decode)]
#[cbor(map)]
struct OfferWire {
    #[n(0)]
    vault: VaultId,
    #[n(1)]
    offerer: PeerAddr,
    #[n(2)]
    #[cbor(with = "minicbor::bytes")]
    secret: [u8; 32],
}

#[derive(Encode, Decode)]
#[cbor(map)]
struct PairRequest {
    /// 0 hello, 1 fetch package, 2 deliver certificate, 3 confirm, 4 invitation hello.
    #[n(0)]
    op: u8,
    #[n(1)]
    #[cbor(with = "minicbor::bytes")]
    proof: [u8; 32],
    /// The certificate (op 2) or the recipient’s member key text (op 4).
    #[n(2)]
    #[cbor(with = "minicbor::bytes")]
    cert: Option<Vec<u8>>,
    /// With the certificate: the joiner's own endpoint (its device key) and addresses.
    #[n(3)]
    addr: Option<PeerAddr>,
}

#[derive(Encode, Decode)]
#[cbor(flat)]
enum PairReply {
    #[n(0)]
    Pending,
    #[n(1)]
    Package(
        #[n(0)]
        #[cbor(with = "minicbor::bytes")]
        Vec<u8>,
    ),
    #[n(2)]
    Denied,
    #[n(3)]
    Done,
    #[n(4)]
    Refused,
}

/// Offer shown as text or QR. Contains the secret: never log it.
pub struct Offer {
    text: Zeroizing<String>,
    typed: Option<(Zeroizing<String>, String)>,
}

impl core::fmt::Debug for Offer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Offer(..)")
    }
}

impl Offer {
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Short code and optional-to-use public contact. Only available for offers opened with typed pairing.
    #[must_use]
    pub fn typed(&self) -> Option<(&str, &str)> {
        self.typed
            .as_ref()
            .map(|(code, contact)| (code.as_str(), contact.as_str()))
    }
}

struct State {
    generation: Arc<()>,
    typed: Option<TypedOffer>,
    invitation: Option<invitation::Acceptance>,
    vault: VaultId,
    secret: PairingSecret,
    package: Zeroizing<Vec<u8>>,
    expires: Instant,
    joiner: Option<[u8; 32]>,
    code: Option<String>,
    approved: Option<bool>,
    /// The joiner's user saw the same code.
    confirmed: bool,
    cert: Option<Vec<u8>>,
}

/// The one open offer of a node.
#[derive(Default)]
pub(crate) struct Pending {
    state: Mutex<Option<State>>,
    changed: Condvar,
}

impl Pending {
    fn lock(&self) -> Result<MutexGuard<'_, Option<State>>> {
        self.state.lock().map_err(|_| Error::Pairing("lock"))
    }

    fn current<'a>(slot: &'a mut Option<State>, generation: &Arc<()>) -> Result<&'a mut State> {
        if !slot
            .as_ref()
            .is_some_and(|s| Arc::ptr_eq(&s.generation, generation))
        {
            return Err(Error::Pairing("offer replaced"));
        }
        if slot.as_ref().is_some_and(|s| Instant::now() >= s.expires) {
            *slot = None;
            return Err(Error::Pairing("offer expired"));
        }
        slot.as_mut().ok_or(Error::Pairing("no open offer"))
    }

    fn wait(&self, approve: impl FnOnce(&str) -> bool) -> Result<(VaultId, Vec<u8>)> {
        let mut slot = self.lock()?;
        let generation = slot
            .as_ref()
            .ok_or(Error::Pairing("no open offer"))?
            .generation
            .clone();
        let mut approve = Some(approve);
        loop {
            let state = Self::current(&mut slot, &generation)?;
            if let Some(cert) = state.cert.take() {
                let vault = state.vault;
                *slot = None;
                return Ok((vault, cert));
            }
            if state.approved.is_none()
                && let Some(code) = state.code.clone()
                && let Some(ask) = approve.take()
            {
                drop(slot);
                let yes = ask(&code);
                crate::pairing_log::approval(yes);
                slot = self.lock()?;
                let state = Self::current(&mut slot, &generation)?;
                state.approved = Some(yes);
                if !yes {
                    state.package.zeroize();
                    // Give the joiner time to collect the denial. Its read or a replacement
                    // offer wakes us immediately and the protocol handler can take the lock.
                    let (mut slot, _) = self
                        .changed
                        .wait_timeout_while(slot, POLL * 4, |s| {
                            s.as_ref()
                                .is_some_and(|s| Arc::ptr_eq(&s.generation, &generation))
                        })
                        .map_err(|_| Error::Pairing("lock"))?;
                    if slot
                        .as_ref()
                        .is_some_and(|s| Arc::ptr_eq(&s.generation, &generation))
                    {
                        *slot = None;
                    }
                    return Err(Error::Pairing("denied"));
                }
                continue;
            }
            let remaining = state.expires.saturating_duration_since(Instant::now());
            slot = self
                .changed
                .wait_timeout(slot, remaining)
                .map_err(|_| Error::Pairing("lock"))?
                .0;
        }
    }
}

impl core::fmt::Debug for Pending {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Pending(..)")
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OfferMode {
    Qr,
    Typed,
    Invitation,
}

impl Node {
    /// Open a single-use offer for `vault` handing out `package` (join file + Secret Key,
    /// sealed per joiner), valid for `ttl`. Replaces an earlier offer.
    ///
    /// # Errors
    /// [`Error::Crypto`] if the OS RNG fails.
    pub fn offer(
        &self,
        vault: VaultId,
        package: Zeroizing<Vec<u8>>,
        ttl: Duration,
    ) -> Result<Offer> {
        self.open_offer(vault, package, ttl, OfferMode::Qr)
    }

    /// Open one offer with both QR and typed OPAQUE admission. The first authenticated peer owns it.
    ///
    /// # Errors
    /// As [`Self::offer`], also on OPAQUE registration failure.
    pub fn offer_with_code(
        &self,
        vault: VaultId,
        package: Zeroizing<Vec<u8>>,
        ttl: Duration,
    ) -> Result<Offer> {
        self.open_offer(vault, package, ttl, OfferMode::Typed)
    }

    fn open_offer(
        &self,
        vault: VaultId,
        package: Zeroizing<Vec<u8>>,
        ttl: Duration,
        mode: OfferMode,
    ) -> Result<Offer> {
        crate::pairing_log::run("offer", || {
            let secret = PairingSecret::generate()?;
            let wire = OfferWire {
                vault,
                offerer: self.addr(),
                secret: *secret.to_bytes(),
            };
            let (typed, shown) = if mode == OfferMode::Qr {
                (None, None)
            } else {
                let (registration, pin) = PakeRegistration::generate(self.id())?;
                let code = if mode == OfferMode::Invitation {
                    pin
                } else {
                    crate::typed_code::display(&self.id(), &pin)
                };
                let shown = (code, crate::typed_code::contact(&wire.offerer)?);
                (
                    Some(TypedOffer {
                        registration: Arc::new(registration),
                        remaining: TYPED_ATTEMPTS,
                    }),
                    Some(shown),
                )
            };
            let text = if mode == OfferMode::Invitation {
                Zeroizing::new(invitation::link(&wire.offerer)?)
            } else {
                let body = Zeroizing::new(Base32Unpadded::encode_string(&Zeroizing::new(encode(
                    &wire,
                )?)));
                let mut text = Zeroizing::new(String::with_capacity(PREFIX.len() + body.len()));
                text.push_str(PREFIX);
                text.push_str(&body);
                text
            };
            let state = State {
                generation: Arc::new(()),
                typed,
                invitation: (mode == OfferMode::Invitation).then(invitation::Acceptance::default),
                vault,
                secret,
                package,
                expires: Instant::now()
                    .checked_add(ttl)
                    .ok_or(Error::Pairing("invalid offer lifetime"))?,
                joiner: None,
                code: None,
                approved: None,
                confirmed: false,
                cert: None,
            };
            *self.pending.lock()? = Some(state);
            self.pending.changed.notify_all();
            Ok(Offer { text, typed: shown })
        })
    }

    /// Wait for a joiner, let the user compare codes (`approve(code)`), then return the new
    /// device's certificate CBOR. The offer is used up either way.
    ///
    /// # Errors
    /// [`Error::Pairing`] when denied or expired.
    pub fn wait_pairing(&self, approve: impl FnOnce(&str) -> bool) -> Result<(VaultId, Vec<u8>)> {
        crate::pairing_log::run("wait_pairing", || self.pending.wait(approve))
    }
}

#[derive(Debug, Clone)]
pub(crate) struct PairHandler {
    pending: Arc<Pending>,
    me: [u8; 32],
    seen: Arc<crate::node::Seen>,
}

impl PairHandler {
    pub(crate) fn new(pending: Arc<Pending>, me: [u8; 32], seen: Arc<crate::node::Seen>) -> Self {
        Self { pending, me, seen }
    }

    fn answer(&self, remote: &[u8; 32], bytes: &[u8]) -> PairReply {
        let Ok(request) = decode::<PairRequest>(bytes) else {
            return PairReply::Refused;
        };
        let Ok(mut guard) = self.pending.state.lock() else {
            return PairReply::Refused;
        };
        let Some(state) = guard.as_mut().filter(|s| Instant::now() <= s.expires) else {
            return PairReply::Refused;
        };
        let Ok(keys) = Pairing::derive(&state.secret, &self.me, remote) else {
            return PairReply::Refused;
        };
        if !keys.check_proof(&request.proof) || state.joiner.is_some_and(|j| &j != remote) {
            return PairReply::Refused;
        }
        // Typed admission reserves the endpoint before it says hello on this protocol.
        if !matches!(request.op, 0 | invitation::HELLO)
            && (state.joiner != Some(*remote) || state.code.is_none())
        {
            return PairReply::Refused;
        }
        match (request.op, state.approved) {
            (invitation::HELLO, _) => {
                state.record_invitation_hello(remote, keys.code(), request.cert)
            }
            (0, _) if state.invitation.is_none() => {
                state.typed = None;
                state.joiner = Some(*remote);
                state.code = Some(keys.code());
                self.pending.changed.notify_all();
                PairReply::Pending
            }
            (3, _) => {
                state.confirmed = true;
                PairReply::Pending
            }
            (1, Some(false)) => {
                *guard = None;
                self.pending.changed.notify_all();
                PairReply::Denied
            }
            // Both screens confirmed before the Secret Key leaves.
            (1, Some(true)) if state.confirmed => keys
                .seal(&state.package)
                .map_or(PairReply::Refused, PairReply::Package),
            (1, _) => PairReply::Pending,
            (2, Some(true))
                if state.confirmed && state.cert.is_none() && request.cert.is_some() =>
            {
                state.cert = request.cert;
                self.pending.changed.notify_all();
                // Trusted only as far as the vault trusts that endpoint id (a certified
                // device, `Node::observed_peers`); the handshake proves the key anyway.
                if let Some(addr) = request.addr {
                    self.seen.record(addr.id, addr.addrs);
                }
                PairReply::Done
            }
            _ => PairReply::Refused,
        }
    }
}

impl ProtocolHandler for PairHandler {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let remote = *connection.remote_id().as_bytes();
        while let Ok((mut send, mut recv)) = connection.accept_bi().await {
            let bytes = recv
                .read_to_end(256 * 1024)
                .await
                .map_err(AcceptError::from_err)?;
            let out = encode(&self.answer(&remote, &bytes)).map_err(AcceptError::from_err)?;
            send.write_all(&out).await.map_err(AcceptError::from_err)?;
            send.finish()?;
        }
        Ok(())
    }
}

/// Joining side of a pairing, on a throwaway endpoint.
pub struct Joining {
    runtime: tokio::runtime::Runtime,
    endpoint: Endpoint,
    connection: Connection,
    keys: Pairing,
    vault: VaultId,
    offerer: PeerAddr,
}

impl core::fmt::Debug for Joining {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Joining")
            .field("vault", &self.vault)
            .finish_non_exhaustive()
    }
}

impl Drop for OfferWire {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

enum PairInput {
    Qr(OfferWire),
    Typed(crate::typed_code::TypedCode, bool),
}

impl PairInput {
    async fn bind(&self, config: &NodeConfig) -> Result<Endpoint> {
        let contact = match self {
            Self::Qr(offer) => Some(&offer.offerer),
            Self::Typed(code, _) => code.explicit_contact(),
        };
        config
            .endpoint_builder(contact)?
            .bind()
            .await
            .map_err(|e| Error::Start(e.to_string()))
    }
}

fn parse_offer(text: &str) -> Result<OfferWire> {
    let bad = || Error::Pairing("not an rspair1- offer");
    let text = Zeroizing::new(text.trim().to_ascii_lowercase());
    let body = text.strip_prefix(PREFIX).ok_or_else(bad)?;
    let bytes = Zeroizing::new(Base32Unpadded::decode_vec(body).map_err(|_| bad())?);
    decode(&bytes).map_err(|_| bad())
}

/// Checks the pairing offer format without contacting the offering device.
///
/// # Errors
/// [`Error::Pairing`] if the offer is malformed.
pub fn validate_offer(text: &str) -> Result<()> {
    parse_offer(text).map(drop)
}

/// Connect to the offering device and say hello; then compare [`Joining::code`].
///
/// # Errors
/// [`Error::Pairing`] on a bad offer or refusal, connection errors.
pub fn join_offer(text: &str, config: &NodeConfig) -> Result<Joining> {
    crate::pairing_log::run("join_offer", || {
        let input = if text
            .trim()
            .get(..PREFIX.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(PREFIX))
        {
            PairInput::Qr(parse_offer(text)?)
        } else {
            PairInput::Typed(crate::typed_code::TypedCode::parse(text)?, false)
        };
        let joining = connect(input, config)?;
        match joining.call(0, None, None)? {
            PairReply::Pending => Ok(joining),
            _ => Err(Error::Pairing("offer refused (used, expired or busy)")),
        }
    })
}

fn connect(input: PairInput, config: &NodeConfig) -> Result<Joining> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| Error::Start(e.to_string()))?;
    let (endpoint, connection, vault, offerer, secret) = runtime.block_on(async {
        let endpoint = input.bind(config).await?;
        let (vault, offerer, secret) = match input {
            PairInput::Qr(offer) => (
                offer.vault,
                offer.offerer.clone(),
                PairingSecret::from_bytes(&offer.secret),
            ),
            PairInput::Typed(code, invitation) => {
                crate::typed_exchange::join(&endpoint, code, invitation).await?
            }
        };
        let connecting = endpoint.connect(offerer.to_endpoint()?, PAIR_ALPN);
        let connection = tokio::time::timeout(CONNECT_TIMEOUT, connecting)
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(|e| Error::Connect(e.to_string()))?;
        Ok::<_, Error>((endpoint, connection, vault, offerer, secret))
    })?;
    let keys = Pairing::derive(&secret, &offerer.id, endpoint.id().as_bytes())?;
    Ok(Joining {
        runtime,
        endpoint,
        connection,
        keys,
        vault,
        offerer,
    })
}

impl Joining {
    fn call(&self, op: u8, cert: Option<Vec<u8>>, addr: Option<PeerAddr>) -> Result<PairReply> {
        let request = PairRequest {
            op,
            proof: self.keys.proof(),
            cert,
            addr,
        };
        self.runtime.block_on(async {
            let io = |e: &dyn std::fmt::Display| Error::Connect(e.to_string());
            let (mut send, mut recv) = self.connection.open_bi().await.map_err(|e| io(&e))?;
            send.write_all(&encode(&request)?)
                .await
                .map_err(|e| io(&e))?;
            send.finish().map_err(|e| io(&e))?;
            let bytes = recv
                .read_to_end(64 * 1024 * 1024)
                .await
                .map_err(|e| io(&e))?;
            decode(&bytes)
        })
    }

    /// Code to compare with the offering device's screen.
    #[must_use]
    pub fn code(&self) -> String {
        self.keys.code()
    }

    #[must_use]
    pub fn vault(&self) -> VaultId {
        self.vault
    }

    /// The offering device, first entry of the new vault's address book.
    #[must_use]
    pub fn offerer(&self) -> &PeerAddr {
        &self.offerer
    }

    /// The user saw the same code on both screens; the other side releases the package only
    /// after this and its own approval.
    ///
    /// # Errors
    /// [`Error::Pairing`] if refused; connection errors.
    pub fn confirm(&self) -> Result<()> {
        crate::pairing_log::run("confirm", || match self.call(3, None, None)? {
            PairReply::Pending => Ok(()),
            _ => Err(Error::Pairing("refused")),
        })
    }

    /// Wait until both sides confirmed; the package (join file + Secret Key).
    ///
    /// # Errors
    /// [`Error::Pairing`] if denied, [`Error::Timeout`].
    pub fn wait_package(&self, timeout: Duration) -> Result<Zeroizing<Vec<u8>>> {
        crate::pairing_log::run("wait_package", || {
            let until = Instant::now() + timeout;
            while Instant::now() < until {
                match self.call(1, None, None)? {
                    PairReply::Package(blob) => {
                        let plain = self.keys.open(&blob)?;
                        return Ok(Zeroizing::new(plain.expose_secret().to_vec()));
                    }
                    PairReply::Pending => std::thread::sleep(POLL),
                    PairReply::Denied => return Err(Error::Pairing("denied on the other device")),
                    PairReply::Done | PairReply::Refused => return Err(Error::Pairing("refused")),
                }
            }
            Err(Error::Timeout)
        })
    }

    /// Hand back this device's certificate so the other device admits it at once.
    ///
    /// # Errors
    /// [`Error::Pairing`] if refused; connection errors.
    pub fn send_cert(self, cert: Vec<u8>) -> Result<()> {
        self.finish(cert, None)
    }

    /// [`Self::send_cert`] plus this device's running endpoint (`Node::addr`), so the other
    /// device can dial it without LAN discovery or a relay.
    ///
    /// # Errors
    /// As [`Self::send_cert`].
    pub fn send_cert_from(self, cert: Vec<u8>, node: &PeerAddr) -> Result<()> {
        self.finish(cert, Some(node.clone()))
    }

    fn finish(self, cert: Vec<u8>, addr: Option<PeerAddr>) -> Result<()> {
        crate::pairing_log::run("send_cert", || {
            let reply = self.call(2, Some(cert), addr)?;
            self.runtime.block_on(async {
                self.connection.close(0u32.into(), b"done");
                self.endpoint.close().await;
            });
            match reply {
                PairReply::Done => Ok(()),
                _ => Err(Error::Pairing("certificate refused")),
            }
        })
    }
}

#[cfg(test)]
mod tests;
