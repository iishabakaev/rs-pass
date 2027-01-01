//! Item types (`docs/product/item-types.md`), field tiers and record encoding.
//!
//! CBOR via `minicbor` with numbered map keys: new fields get new numbers,
//! numbers are never reused, unknown keys are skipped on decode. Fields added
//! after a format ships must be `Option` or `#[cbor(default)]`, or older records
//! stop decoding.

mod attachments;
mod field;
mod hlc;
mod id;
mod item;
mod kind;
mod passkey;
mod record;
mod reference;
mod secret;
mod tier;
#[cfg(feature = "wifi-qr")]
mod wifi;

#[cfg(feature = "wifi-qr")]
pub use wifi::WifiQrError;

pub use attachments::{
    AttachmentError, Attachments, MAX_ATTACHMENT_BYTES, MAX_ATTACHMENTS, read_attachment,
};
pub use field::{FieldInput, FieldKey, FieldKind, FieldRef};
pub use hlc::Hlc;
pub use id::{CustomFieldId, DeviceId, ItemId, ShareId, VaultId};
pub use item::{CustomField, CustomKind, Item, PASSWORD_HISTORY, Timestamp};
pub use kind::{
    Address, AgeKey, ApiCredential, BankAccount, Card, CryptoWallet, Dismissal, Finding,
    IdDocument, Identity, ItemKind, ItemType, Login, Note, OpenbaoCredential, PasswordHistoryEntry,
    SoftwareLicense, SshKey, Totp, UrlMatch, UrlRule, Wifi,
};
pub use passkey::{Passkey, PasskeyIndex};
pub use record::Record;
pub use reference::{Reference, stored_scalar};
pub use secret::{SecretBytes, SecretText};
pub use tier::{IndexTier, SecretTier};

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Malformed CBOR. Message carries position and structure only, never values.
    #[error("cannot decode {what}: {reason}")]
    Decode { what: &'static str, reason: String },
    #[error("cannot encode {what}")]
    Encode { what: &'static str },
    #[error("index and secret tier belong to different items")]
    TierMismatch,
    #[error("no item field {key}")]
    UnknownField { key: String },
    #[error("item field {key} takes another kind of value")]
    FieldType { key: &'static str },
}

pub type Result<T, E = Error> = core::result::Result<T, E>;
