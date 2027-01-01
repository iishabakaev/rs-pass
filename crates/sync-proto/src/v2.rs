//! Composite signatures for a new single-owner vault. The caller selects this
//! protocol and pins the owner and scope independently of incoming packets.
//! Never retry a failed check through the legacy protocol.

mod cert;
mod log;
mod revision;
mod wire;

use minicbor::{CborLen, Encode, bytes::ByteArray};
use rs_pass_crypto::signature_v2::{VERSION, VerifyingKey};
use rs_pass_model::VaultId;
use sha2::{Digest, Sha256};

use crate::{Error, Result, format_error};

pub use cert::{CertifiedDevice, DeviceCert, MAX_CERT};
pub use log::{Cursor, Frame, LogRead, append_frame, continue_log, log_header, read_log};
pub use revision::{MAX_RECORD, SignedRevision, VerifiedRevision};

type WireScope = (u8, VaultId, ByteArray<32>, u64);

/// Expected signature profile and lineage. Key epochs advance independently.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, CborLen)]
#[cbor(array)]
pub struct Scope {
    #[n(0)]
    version: u8,
    #[n(1)]
    vault: VaultId,
    #[n(2)]
    #[cbor(with = "minicbor::bytes")]
    root: [u8; 32],
    #[n(3)]
    generation: u64,
}

impl Scope {
    /// Derive the first generation from the original owner's public keys.
    /// On unlock compare with the independently pinned scope before trusting it.
    ///
    /// # Errors
    /// Invalid X-Wing public key length or encoding failure.
    pub fn genesis(
        vault: VaultId,
        owner: [u8; 16],
        xwing: &[u8],
        owner_pk: &VerifyingKey,
    ) -> Result<Self> {
        if xwing.len() != 1216 {
            return Err(format_error("root", "invalid X-Wing key length"));
        }
        let body = wire::encode((
            "rs-pass/v2/root",
            vault,
            wire::bytes(&owner),
            wire::bytes(xwing),
            wire::bytes(owner_pk.as_bytes()),
        ))?;
        Self::from_pin(vault, Sha256::digest(body).into(), 1)
    }

    /// Restore a trusted pin. A key rotation retains the original root.
    ///
    /// # Errors
    /// Generation must fit a positive signed 64-bit database integer.
    pub fn from_pin(vault: VaultId, root: [u8; 32], generation: u64) -> Result<Self> {
        if generation == 0 || i64::try_from(generation).is_err() {
            return Err(format_error("scope", "invalid generation"));
        }
        Ok(Self {
            version: VERSION,
            vault,
            root,
            generation,
        })
    }

    #[must_use]
    pub fn vault_id(&self) -> VaultId {
        self.vault
    }

    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        self.root
    }

    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    fn check(&self, (version, vault, root, generation): WireScope) -> Result<()> {
        if version > VERSION {
            return Err(Error::NewerFormat("signature scope"));
        }
        if version != VERSION
            || vault != self.vault
            || *root != self.root
            || generation != self.generation
        {
            return Err(Error::Signature);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
