//! Dev secrets: encrypted config files committed next to code (`docs/product/dev-secrets.md`,
//! construction `docs/tech/crypto.md` § Dev secret files). Pure: bytes in, bytes out; keys
//! come from a [`KeyRing`] (the CLI adapts an unlocked vault).

mod ansible;
mod binary;
mod document;
mod engine;
mod env;
mod ini;
mod integrity;
mod json;
mod leaf;
mod meta;
mod operation_log;
mod path;
mod toml;
mod yaml;

use rs_pass_crypto::{DataKey, UserPublicKey};
use rs_pass_model::VaultId;
use zeroize::Zeroizing;

pub use ansible::{ansible_vault_decrypt, ansible_vault_import};
pub use engine::{
    decrypt, encrypt, env_values, env_values_with_resolution, reencrypt, reencrypt_for_recipients,
    rotate, rotate_for_recipients, update_keys,
};
pub use meta::{RecipientInfo, recipients};
pub use path::{Path, Segment};

/// Supported file formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Format {
    Json,
    Yaml,
    Toml,
    /// `KEY=value` lines.
    Env,
    /// Case-sensitive sections and single-line string values.
    Ini,
    /// Any other file, encrypted whole.
    Binary,
}

impl Format {
    /// From the file name, ignoring a `.rs-pass` infix (`app.rs-pass.yaml`).
    #[must_use]
    pub fn from_name(name: &str) -> Self {
        let lower = name.to_ascii_lowercase();
        let file = lower.rsplit(['/', '\\']).next().unwrap_or(&lower);
        let ext = file.rsplit_once('.').map_or("", |(_, e)| e);
        match ext {
            "json" => Self::Json,
            "yaml" | "yml" => Self::Yaml,
            "toml" => Self::Toml,
            "env" => Self::Env,
            "ini" => Self::Ini,
            _ if file.starts_with(".env") => Self::Env,
            _ => Self::Binary,
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Malformed file. Reason gives position or structure, never values.
    #[error("cannot parse {format:?} file: {reason}")]
    Parse { format: Format, reason: String },
    #[error("file is already encrypted")]
    AlreadyEncrypted,
    #[error("file is not encrypted")]
    NotEncrypted,
    /// No recipient of the file is available here (other vault, other user).
    #[error("no key on this device can open the file")]
    NoRecipient,
    /// Values, references or authenticated metadata were changed outside rs-pass.
    #[error("file integrity check failed")]
    Integrity,
    #[error(
        "recipient roster is unauthenticated; rotate with an independently verified complete replacement roster"
    )]
    UnauthenticatedRecipients,
    #[error("file vault recipient differs from the selected vault")]
    RecipientVaultMismatch,
    #[error("value at {0} is plaintext in an encrypted file")]
    PlaintextValue(String),
    #[error("unsupported value at {0}")]
    Unsupported(String),
    #[error("reference {0} could not be resolved")]
    Reference(String),
    #[error(transparent)]
    Crypto(#[from] rs_pass_crypto::Error),
}

pub type Result<T, E = Error> = core::result::Result<T, E>;

/// Keys available on this device; implemented over an unlocked vault.
pub trait KeyRing {
    /// The vault a new file is encrypted for (default recipient).
    fn vault_id(&self) -> Option<VaultId>;
    /// Wrap under the current vault key; returns `(vault, epoch, blob)`.
    ///
    /// # Errors
    /// Crypto errors.
    fn wrap_for_vault(&self, key: &DataKey, file_id: &[u8; 16]) -> Result<(VaultId, u32, Vec<u8>)>;
    /// # Errors
    /// [`Error::NoRecipient`] for another vault or unknown epoch; crypto errors.
    fn unwrap_from_vault(
        &self,
        vault: VaultId,
        epoch: u32,
        blob: &[u8],
        file_id: &[u8; 16],
    ) -> Result<DataKey>;
    /// This device's user, if it can open user-addressed keys.
    fn user(&self) -> Option<UserPublicKey>;
    /// # Errors
    /// Crypto errors if not addressed to this user.
    fn open_for_user(&self, blob: &[u8], file_id: &[u8; 16]) -> Result<DataKey>;
    /// Resolve an `rs-pass://vault/item/field` reference.
    ///
    /// # Errors
    /// [`Error::Reference`].
    fn resolve(&self, reference: &str) -> Result<Zeroizing<String>>;
}

/// Who can open a file besides the vault.
#[derive(Debug, Clone, Default)]
pub struct Recipients {
    /// Include the key ring's vault (default true for new files).
    pub vault: bool,
    pub users: Vec<UserPublicKey>,
}
