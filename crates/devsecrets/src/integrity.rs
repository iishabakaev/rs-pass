//! Metadata V2 binds the complete roster and format to the existing leaf digest.

use minicbor::Encode;
use sha2::{Digest, Sha256};

use crate::meta::{Meta, Recipient};
use crate::{Error, Format, KeyRing, Result};

#[derive(Encode)]
#[cbor(array)]
struct Integrity<'a> {
    #[n(0)]
    domain: &'a str,
    #[n(1)]
    version: u8,
    #[n(2)]
    format: u8,
    #[n(3)]
    #[cbor(with = "minicbor::bytes")]
    file_id: &'a [u8; 16],
    #[n(4)]
    #[cbor(with = "minicbor::bytes")]
    leaves: &'a [u8; 32],
    #[n(5)]
    recipients: &'a [Recipient],
}

pub(crate) fn hash(meta: &Meta, format: Format, leaves: [u8; 32]) -> Result<[u8; 32]> {
    if meta.version == 1 {
        return Ok(leaves);
    }
    let encoded = minicbor::to_vec(Integrity {
        domain: "rs-pass/v2/dev/integrity",
        version: meta.version,
        format: match format {
            Format::Json => 0,
            Format::Yaml => 1,
            Format::Toml => 2,
            Format::Env => 3,
            Format::Ini => 4,
            Format::Binary => 5,
        },
        file_id: &meta.file_id,
        leaves: &leaves,
        recipients: &meta.recipients,
    })
    .map_err(|_| Error::Integrity)?;
    Ok(Sha256::digest(encoded).into())
}

/// Source-derived output access requires an authenticated roster and cannot substitute
/// the selected vault for a different source vault that a user key happens to open.
pub(crate) fn require_retained_roster(meta: &Meta, ring: &dyn KeyRing) -> Result<()> {
    if meta.version != Meta::CURRENT_VERSION {
        return Err(Error::UnauthenticatedRecipients);
    }
    if meta
        .recipients
        .iter()
        .any(|recipient| recipient.vault.is_some() && recipient.vault != ring.vault_id())
    {
        return Err(Error::RecipientVaultMismatch);
    }
    Ok(())
}
