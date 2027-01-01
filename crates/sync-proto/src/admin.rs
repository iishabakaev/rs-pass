//! Owner approval for a scoped replacement of a relay's signed join file.

use minicbor::{Decode, Encode};
use rs_pass_crypto::{Purpose, Signature, SigningKey, VerifyingKey};
use rs_pass_model::{DeviceId, VaultId};
use sha2::{Digest as _, Sha256};

use crate::membership::{Role, UserId};
use crate::{JoinInfo, Result, decode_error, format_error};

const FILE_PREFIX: &[u8] = b"rs-pass-admin-v1\0";

/// The operator must select the same action the owner signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode)]
#[cbor(flat)]
pub enum AdminAction {
    #[n(0)]
    RevokeDevice,
    #[n(1)]
    GrantService(#[n(0)] Role),
    #[n(2)]
    SetServiceRole(#[n(0)] Role),
    #[n(3)]
    RemoveService,
}

/// Vault, selected action, exact previous join state and its signed replacement.
#[derive(Debug, Encode, Decode)]
#[cbor(map)]
pub struct AdminChange {
    #[n(0)]
    pub vault: VaultId,
    #[n(1)]
    pub device: DeviceId,
    #[n(2)]
    pub action: AdminAction,
    #[n(3)]
    #[cbor(with = "minicbor::bytes")]
    pub owner: UserId,
    #[n(4)]
    #[cbor(with = "minicbor::bytes")]
    pub base: [u8; 32],
    #[n(5)]
    #[cbor(with = "minicbor::bytes")]
    pub join: Vec<u8>,
    /// Public certificate of the service device in a grant, including before first login.
    #[n(6)]
    #[cbor(with = "minicbor::bytes")]
    pub certificate: Option<Vec<u8>>,
}

#[derive(Encode, Decode)]
struct Approval {
    #[n(0)]
    change: AdminChange,
    #[n(1)]
    #[cbor(with = "minicbor::bytes")]
    signature: [u8; 64],
}

impl AdminChange {
    /// Digest of the canonical encoding of a join file.
    ///
    /// # Errors
    /// If the join cannot be encoded.
    pub fn base_digest(join: &JoinInfo) -> Result<[u8; 32]> {
        Ok(Sha256::digest(join.to_cbor()?).into())
    }

    /// Encode and sign the complete approval.
    ///
    /// # Errors
    /// If the approval cannot be encoded.
    pub fn sign(self, key: &SigningKey) -> Result<Vec<u8>> {
        let signature = key.sign(Purpose::AdminChange, &self.signed_bytes()?);
        let mut bytes = FILE_PREFIX.to_vec();
        minicbor::encode(
            Approval {
                change: self,
                signature: signature.to_bytes(),
            },
            &mut bytes,
        )
        .map_err(|_| format_error("admin approval", "cannot encode"))?;
        Ok(bytes)
    }

    /// Decode the approval. Verify the returned signature under the current owner key.
    ///
    /// # Errors
    /// If the approval is malformed or has trailing data.
    pub fn decode(bytes: &[u8]) -> Result<(Self, Signature)> {
        let bytes = bytes
            .strip_prefix(FILE_PREFIX)
            .ok_or_else(|| format_error("admin approval", "missing file prefix"))?;
        let mut decoder = minicbor::Decoder::new(bytes);
        let Approval { change, signature } = decoder
            .decode()
            .map_err(|e| decode_error("admin approval", &e))?;
        if decoder.position() != bytes.len() {
            return Err(format_error("admin approval", "trailing data"));
        }
        Ok((change, Signature::from_bytes(&signature)))
    }

    /// Verify the complete approval under a trusted owner key.
    ///
    /// # Errors
    /// If the signature is invalid.
    pub fn verify(&self, owner: &VerifyingKey, signature: &Signature) -> Result<()> {
        owner
            .verify(Purpose::AdminChange, &self.signed_bytes()?, signature)
            .map_err(|_| crate::Error::Signature)
    }

    fn signed_bytes(&self) -> Result<Vec<u8>> {
        minicbor::to_vec(self).map_err(|_| format_error("admin approval", "cannot encode"))
    }
}
