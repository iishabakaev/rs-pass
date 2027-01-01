//! Account proof for a read-only browser session. Tokens and login signatures
//! belong to a different domain from native device sessions.

use minicbor::{Decode, Encode};
use rs_pass_model::VaultId;

use super::NONCE_LEN;

#[derive(Debug, Encode, Decode)]
#[cbor(map)]
pub struct Account {
    #[n(0)]
    #[cbor(with = "minicbor::bytes")]
    pub user: [u8; 16],
}

#[derive(Debug, Encode, Decode)]
#[cbor(map)]
pub struct Login {
    #[n(0)]
    #[cbor(with = "minicbor::bytes")]
    pub nonce: [u8; NONCE_LEN],
    #[n(1)]
    #[cbor(with = "minicbor::bytes")]
    pub signature: [u8; 64],
    #[n(2)]
    #[cbor(with = "minicbor::bytes")]
    pub user: [u8; 16],
}

/// Transcript signed with the creator account key and `Purpose::Challenge`.
#[must_use]
pub fn message(vault: VaultId, user: &[u8; 16], nonce: &[u8; NONCE_LEN]) -> Vec<u8> {
    let mut message = b"rs-pass/v1/web-vault/login\0".to_vec();
    message.extend_from_slice(vault.as_bytes());
    message.extend_from_slice(user);
    message.extend_from_slice(nonce);
    message
}
