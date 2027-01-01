//! Two bounded QUIC streams carry OPAQUE KE1/KE2, then KE3/the authenticated vault ID.
//! The ordinary pairing protocol still requires both users to compare and confirm its code.

use std::sync::Arc;
use std::time::Duration;

use iroh::Endpoint;
use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::protocol::{AcceptError, ProtocolHandler};
use rs_pass_crypto::{PairingSecret, PakeClient};
use rs_pass_model::VaultId;
use zeroize::Zeroizing;

use crate::node::{CONNECT_TIMEOUT, PeerAddr};
use crate::pairing::Pending;
use crate::protocol::{decode, encode};
use crate::typed_code::TypedCode;
use crate::{Error, Result};

pub(crate) const TYPED_ALPN: &[u8] = b"rs-pass/pake/1";
pub(crate) const INVITE_ALPN: &[u8] = b"rs-pass/invite-pake/1";
const MAX_MESSAGE: usize = 1024;
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(20);

fn rejected() -> Error {
    Error::Pairing("typed pairing expired, unavailable or not authorized")
}

pub(crate) fn binding(
    conn: &Connection,
    server: &[u8; 32],
    client: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>> {
    let context = [server.as_slice(), client.as_slice()].concat();
    let mut out = Zeroizing::new([0; 32]);
    conn.export_keying_material(out.as_mut(), b"EXPORTER-rs-pass-typed-pair-v1", &context)
        .map_err(|_| rejected())?;
    Ok(out)
}

async fn read(rx: &mut RecvStream) -> Result<Vec<u8>> {
    rx.read_to_end(MAX_MESSAGE).await.map_err(|_| rejected())
}

async fn write(tx: &mut SendStream, bytes: &[u8]) -> Result<()> {
    tx.write_all(bytes).await.map_err(|_| rejected())?;
    tx.finish().map_err(|_| rejected())
}

async fn call(conn: &Connection, message: &[u8]) -> Result<Vec<u8>> {
    let (mut tx, mut rx) = conn.open_bi().await.map_err(|_| rejected())?;
    write(&mut tx, message).await?;
    read(&mut rx).await
}

#[derive(Clone, Debug)]
pub(crate) struct TypedHandler {
    pending: Arc<Pending>,
    server: [u8; 32],
    invitation: bool,
}

impl TypedHandler {
    pub(crate) fn new(pending: Arc<Pending>, server: [u8; 32], invitation: bool) -> Self {
        Self {
            pending,
            server,
            invitation,
        }
    }

    async fn exchange(&self, conn: &Connection) -> Result<()> {
        let client = *conn.remote_id().as_bytes();
        let channel = binding(conn, &self.server, &client)?;
        let (mut tx, mut rx) = conn.accept_bi().await.map_err(|_| rejected())?;
        let ke1 = read(&mut rx).await?;
        let offer = self.pending.charge_typed_attempt(self.invitation)?;
        let registration = Arc::clone(&offer);
        let (attempt, ke2) =
            tokio::task::spawn_blocking(move || registration.begin(&ke1, &channel))
                .await
                .map_err(|_| rejected())?
                .map_err(|_| rejected())?;
        write(&mut tx, &ke2).await?;
        let (mut tx, mut rx) = conn.accept_bi().await.map_err(|_| rejected())?;
        let ke3 = read(&mut rx).await?;
        let secret = attempt.finish(&ke3).map_err(|_| rejected())?;
        let vault = self.pending.accept_typed(&offer, client, secret)?;
        write(&mut tx, &encode(&vault)?).await?;
        tx.stopped().await.map_err(|_| rejected())?;
        Ok(())
    }
}

impl ProtocolHandler for TypedHandler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        tokio::time::timeout(EXCHANGE_TIMEOUT, self.exchange(&conn))
            .await
            .map_err(AcceptError::from_err)?
            .map_err(AcceptError::from_err)
    }
}

pub(crate) async fn join(
    endpoint: &Endpoint,
    code: TypedCode,
    invitation: bool,
) -> Result<(VaultId, PeerAddr, PairingSecret)> {
    let peer = code.locate(endpoint).await?;
    let conn = tokio::time::timeout(
        CONNECT_TIMEOUT,
        endpoint.connect(
            peer.to_endpoint()?,
            if invitation { INVITE_ALPN } else { TYPED_ALPN },
        ),
    )
    .await
    .map_err(|_| Error::Timeout)?
    .map_err(|_| rejected())?;
    let channel = binding(&conn, &peer.id, endpoint.id().as_bytes())?;
    let server = peer.id;
    let exchange = async {
        let pin = code.pin;
        let (client, ke1) = PakeClient::begin(&pin).map_err(|_| rejected())?;
        let ke2 = call(&conn, &ke1).await?;
        let (secret, ke3) =
            tokio::task::spawn_blocking(move || client.finish(&pin, &server, &channel, &ke2))
                .await
                .map_err(|_| rejected())?
                .map_err(|_| rejected())?;
        let vault = decode::<VaultId>(&call(&conn, &ke3).await?)?;
        Ok((vault, peer, secret))
    };
    tokio::time::timeout(EXCHANGE_TIMEOUT, exchange)
        .await
        .map_err(|_| Error::Timeout)?
}
