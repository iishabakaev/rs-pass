//! Metadata block: file id, recipients with wrapped data keys, integrity tag.

use base64ct::{Base64UrlUnpadded, Encoding};
use minicbor::{Decode, Encode};
use rs_pass_crypto::UserPublicKey;
use rs_pass_model::VaultId;
use std::collections::HashSet;

use crate::{Error, Format, Result};

#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub(crate) struct Meta {
    #[n(0)]
    pub(crate) version: u8,
    #[n(1)]
    #[cbor(with = "minicbor::bytes")]
    pub(crate) file_id: [u8; 16],
    #[n(2)]
    pub(crate) recipients: Vec<Recipient>,
    #[n(3)]
    #[cbor(with = "minicbor::bytes")]
    pub(crate) mac: Vec<u8>,
}

#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub(crate) struct Recipient {
    /// 0 vault, 1 user.
    #[n(0)]
    pub(crate) kind: u8,
    #[n(1)]
    pub(crate) vault: Option<VaultId>,
    #[n(2)]
    pub(crate) epoch: Option<u32>,
    /// User public key (X-Wing || Ed25519), kept so `rotate` can re-wrap.
    #[n(3)]
    #[cbor(with = "minicbor::bytes")]
    pub(crate) user: Option<Vec<u8>>,
    #[n(4)]
    #[cbor(with = "minicbor::bytes")]
    pub(crate) wrapped: Vec<u8>,
}

pub(crate) const VAULT: u8 = 0;
pub(crate) const USER: u8 = 1;

impl Recipient {
    pub(crate) fn user_key(&self) -> Option<UserPublicKey> {
        let bytes = self.user.as_ref()?;
        let split = bytes.len().checked_sub(32)?;
        let (xwing, signing) = bytes.split_at(split);
        UserPublicKey::from_parts(xwing, signing.try_into().ok()?).ok()
    }
}

pub(crate) fn user_bytes(key: &UserPublicKey) -> Vec<u8> {
    [key.xwing_bytes().as_slice(), &key.signing().to_bytes()].concat()
}

impl Meta {
    pub(crate) const CURRENT_VERSION: u8 = 2;

    pub(crate) fn to_text(&self) -> String {
        Base64UrlUnpadded::encode_string(&minicbor::to_vec(self).unwrap_or_default())
    }

    pub(crate) fn from_text(format: Format, text: &str) -> Result<Self> {
        let bad = || Error::Parse {
            format,
            reason: "malformed rs_pass metadata".to_owned(),
        };
        let bytes = Base64UrlUnpadded::decode_vec(text.trim()).map_err(|_| bad())?;
        let meta: Self = minicbor::decode(&bytes).map_err(|_| bad())?;
        if !matches!(meta.version, 1 | Self::CURRENT_VERSION) {
            return Err(bad());
        }
        if meta.version == Self::CURRENT_VERSION {
            if minicbor::to_vec(&meta).map_err(|_| bad())? != bytes {
                return Err(bad());
            }
            meta.validate_recipients(format)?;
        }
        Ok(meta)
    }

    pub(crate) fn validate_recipients(&self, format: Format) -> Result<()> {
        let mut vaults = HashSet::new();
        let mut users = HashSet::new();
        if self.recipients.is_empty() {
            return Err(invalid_recipient(format));
        }
        for recipient in &self.recipients {
            let valid = match (
                recipient.kind,
                recipient.vault,
                recipient.epoch,
                recipient.user.as_ref(),
            ) {
                (VAULT, Some(vault), Some(_), None) => vaults.insert(vault),
                (USER, None, None, Some(_)) => recipient
                    .user_key()
                    .is_some_and(|key| users.insert(key.fingerprint())),
                _ => false,
            };
            if !valid || recipient.wrapped.is_empty() {
                return Err(invalid_recipient(format));
            }
        }
        Ok(())
    }
}

/// Recipient as shown to users.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecipientInfo {
    Vault {
        vault: VaultId,
        epoch: u32,
    },
    /// Hex SHA-256 fingerprint of the user's X-Wing key.
    User {
        fingerprint: String,
    },
}

/// Recipients of an encrypted file, without decrypting it.
///
/// Without opening the file the roster is unverified metadata, including in V2.
/// It is not authorization to grant new access.
///
/// # Errors
/// [`Error::NotEncrypted`], parse errors.
pub fn recipients(bytes: &[u8], format: Format) -> Result<Vec<RecipientInfo>> {
    let doc = crate::document::parse(format, bytes)?;
    let meta = Meta::from_text(format, &doc.meta().ok_or(Error::NotEncrypted)?)?;
    meta.recipients
        .iter()
        .map(|r| match (r.kind, r.vault, r.epoch, r.user.as_ref()) {
            (VAULT, Some(vault), _, None) => Ok(RecipientInfo::Vault {
                vault,
                epoch: r.epoch.unwrap_or(1),
            }),
            (USER, None, None, Some(_)) => r
                .user_key()
                .map(|k| RecipientInfo::User {
                    fingerprint: hex(&k.fingerprint()),
                })
                .ok_or_else(|| invalid_recipient(format)),
            _ => Err(invalid_recipient(format)),
        })
        .collect()
}

fn invalid_recipient(format: Format) -> Error {
    Error::Parse {
        format,
        reason: "malformed rs_pass recipient".to_owned(),
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            for nibble in [b >> 4, b & 0x0f] {
                s.extend(char::from_digit(u32::from(nibble), 16));
            }
            s
        })
}

#[cfg(test)]
mod tests;
