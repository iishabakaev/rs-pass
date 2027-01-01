//! One policy for the device endpoint and the temporary endpoint used during enrollment.

use std::future::ready;

use iroh::Endpoint;
use iroh::endpoint::{
    AfterHandshakeOutcome, Builder, Connection, EndpointHooks, QuicTransportConfig, presets,
};
use noq_proto::crypto::rustls::HandshakeData;
use rustls::NamedGroup;

use crate::{Error, Result};

pub(crate) fn builder() -> Result<Builder> {
    let provider = rs_pass_tls::hybrid_provider()
        .map_err(|_| Error::Start("hybrid key exchange unavailable".into()))?;
    // iroh can issue tickets even with a zero client cache. Give a resuming peer no
    // stream credit in its remembered transport parameters (RFC 9000 §7.4.1).
    let transport = QuicTransportConfig::builder()
        .max_concurrent_bidi_streams(0u32.into())
        .max_concurrent_uni_streams(0u32.into())
        .datagram_receive_buffer_size(None)
        .build();
    Ok(Endpoint::builder(presets::Empty)
        .crypto_provider(provider)
        .keylog(false)
        .max_tls_tickets(0)
        .transport_config(transport)
        .hooks(HybridHandshake))
}

#[derive(Debug)]
struct HybridHandshake;

impl EndpointHooks for HybridHandshake {
    fn after_handshake(
        &self,
        conn: &Connection,
    ) -> impl Future<Output = AfterHandshakeOutcome> + Send {
        let group = conn
            .handshake_data()
            .and_then(|data| data.downcast::<HandshakeData>().ok())
            .and_then(|data| data.negotiated_key_exchange_group);
        if group != Some(NamedGroup::X25519MLKEM768) {
            return ready(AfterHandshakeOutcome::Reject {
                error_code: 1u32.into(),
                reason: b"hybrid key exchange required".to_vec(),
            });
        }
        // Restore the normal bidirectional stream limit only after peer authentication.
        conn.set_max_concurrent_bi_streams(100u32.into());
        ready(AfterHandshakeOutcome::Accept)
    }
}

#[cfg(test)]
mod tests;
