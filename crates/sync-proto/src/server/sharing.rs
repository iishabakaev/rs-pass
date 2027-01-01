//! Wire format for encrypted server snapshot shares.
use minicbor::{Decode, Encode};
use rs_pass_crypto::{Purpose, Signature, VerifyingKey};
use rs_pass_model::{ShareId, VaultId};
use sha2::{Digest as _, Sha256};

pub const MAX_CIPHERTEXT: usize = 256 * 1024;
pub const MAX_ESCROW_CIPHERTEXT: usize = 8 * 1024 * 1024;
pub const MAX_ENVELOPE: usize = 2048;
pub const MAX_ITEMS: usize = 25;
pub const MAX_VAULT_ITEMS: usize = 2048;
pub const MAX_OPENINGS: u32 = 100;
pub const MAX_ACTIVE: i64 = 32;
pub const MAX_ACTIVE_ESCROWS: i64 = 4;
pub const MAX_LIFETIME_MS: u64 = 366 * 24 * 60 * 60 * 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Open,
    Request,
    Claim,
}

impl Operation {
    /// Payload for the purpose-separated signature.
    #[must_use]
    pub fn message(self, vault: VaultId, share: ShareId) -> [u8; 33] {
        let mut message = [0; 33];
        message[..16].copy_from_slice(vault.as_bytes());
        message[16..32].copy_from_slice(share.as_bytes());
        message[32] = match self {
            Self::Open => 0,
            Self::Request => 1,
            Self::Claim => 2,
        };
        message
    }
}

#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub struct Issue {
    #[n(0)]
    pub id: ShareId,
    #[n(1)]
    pub lifetime_ms: u64,
    #[n(2)]
    #[cbor(with = "minicbor::bytes")]
    pub verifier: [u8; 32],
    #[n(3)]
    pub parcel: Parcel,
    #[n(4)]
    pub openings: u32,
    #[n(5)]
    pub delay_ms: u64,
    #[n(6)]
    #[cbor(with = "minicbor::bytes")]
    pub escrow_signer: Option<[u8; 32]>,
}

#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub struct Parcel {
    #[n(0)]
    #[cbor(with = "minicbor::bytes")]
    pub ciphertext: Vec<u8>,
    #[n(1)]
    #[cbor(with = "minicbor::bytes")]
    pub wrapped_key: Option<Vec<u8>>,
}

/// A refreshed capsule carries the owner's signature over the encrypted snapshot and HPKE wrap.
#[derive(Debug, Encode, Decode)]
#[cbor(map)]
pub struct EscrowKey {
    #[n(0)]
    #[cbor(with = "minicbor::bytes")]
    pub wrapped: Vec<u8>,
    #[n(1)]
    pub signature: Proof,
}

impl Parcel {
    #[must_use]
    pub fn escrow_message(&self, vault: VaultId, share: ShareId, wrapped: &[u8]) -> [u8; 64] {
        let mut message = [0; 64];
        message[..16].copy_from_slice(vault.as_bytes());
        message[16..32].copy_from_slice(share.as_bytes());
        message[32..].copy_from_slice(&self.commitment(wrapped));
        message
    }

    /// Authenticate the owner-signed escrow capsule and return its HPKE wrap.
    #[must_use]
    pub fn verified_escrow(
        &self,
        vault: VaultId,
        id: ShareId,
        signer: &[u8; 32],
    ) -> Option<Vec<u8>> {
        let key = VerifyingKey::from_bytes(signer).ok()?;
        let envelope: EscrowKey = super::decode(self.wrapped_key.as_deref()?).ok()?;
        let message = self.escrow_message(vault, id, &envelope.wrapped);
        key.verify(
            Purpose::EmergencyEscrow,
            &message,
            &Signature::from_bytes(&envelope.signature.0),
        )
        .ok()?;
        Some(envelope.wrapped)
    }

    /// Commitment to both opaque fields, sent to the contact in the invitation fragment.
    #[must_use]
    pub fn emergency_commitment(&self) -> [u8; 32] {
        self.commitment(self.wrapped_key.as_deref().unwrap_or_default())
    }

    fn commitment(&self, wrapped: &[u8]) -> [u8; 32] {
        Sha256::new()
            .chain_update(b"rs-pass/v1/emergency-parcel")
            .chain_update((wrapped.len() as u64).to_be_bytes())
            .chain_update(wrapped)
            .chain_update(&self.ciphertext)
            .finalize()
            .into()
    }
}

#[derive(Debug, Clone, Copy, Encode, Decode)]
#[cbor(map)]
pub struct Summary {
    #[n(0)]
    pub id: ShareId,
    #[n(1)]
    pub expires_ms: u64,
    #[n(2)]
    pub openings: u32,
    #[n(3)]
    pub delay_ms: u64,
    #[n(4)]
    pub ready_ms: Option<u64>,
    #[n(5)]
    pub escrow: bool,
}

#[derive(Debug, Encode, Decode)]
#[cbor(transparent)]
pub struct Shares(#[n(0)] pub Vec<Summary>);

#[derive(Encode, Decode)]
#[cbor(transparent)]
pub struct Proof(#[cbor(n(0), with = "minicbor::bytes")] pub [u8; 64]);

impl core::fmt::Debug for Proof {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Proof").finish_non_exhaustive()
    }
}
