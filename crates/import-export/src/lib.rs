//! Import from other managers and export (`docs/product/import-export.md`).
//!
//! Pure: bytes in, [`Item`]s plus [`Warning`]s out, and back. No file or vault access.
//! Errors and warnings never contain field values.

mod bitwarden;
mod csv_export;
mod csv_import;
mod cxf;
mod detect;
mod draft;
mod kdbx;
mod native;
mod onepux;
mod operation_log;
mod totp;
mod warning;

use rs_pass_model::{Item, Timestamp, VaultId};
use secrecy::SecretString;
use zeroize::Zeroizing;

pub use csv_export::{export_csv, export_csv_with_warnings};
pub use cxf::{export_cxf, export_passkeys};
pub use detect::detect;
pub use native::export_native;
pub use warning::{Warning, WarningKind};

/// Supported source formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Format {
    /// Unencrypted Bitwarden `.json` export.
    BitwardenJson,
    BitwardenCsv,
    ChromeCsv,
    FirefoxCsv,
    /// Apple Passwords / Safari CSV.
    AppleCsv,
    /// KDBX 4 database (password and/or key file).
    KeePass,
    /// 1Password `.1pux`.
    OnePassword,
    /// CSV written by [`export_csv`].
    RsPassCsv,
    /// Encrypted file written by [`export_native`].
    RsPassNative,
    /// FIDO Credential Exchange Format, unencrypted JSON (also written by [`export_cxf`]).
    Cxf,
}

impl core::fmt::Display for Format {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::BitwardenJson => "Bitwarden JSON",
            Self::BitwardenCsv => "Bitwarden CSV",
            Self::ChromeCsv => "Chrome CSV",
            Self::FirefoxCsv => "Firefox CSV",
            Self::AppleCsv => "Apple Passwords CSV",
            Self::KeePass => "KeePass KDBX",
            Self::OnePassword => "1Password 1PUX",
            Self::RsPassCsv => "rs-pass CSV",
            Self::RsPassNative => "rs-pass encrypted export",
            Self::Cxf => "CXF",
        })
    }
}

/// Context for one import run. `Debug` omits the key file contents.
#[derive(Clone, Copy)]
pub struct ImportOptions<'a> {
    /// Vault the new items go to.
    pub vault_id: VaultId,
    /// Used where the source has no timestamps.
    pub now: Timestamp,
    /// KDBX master password or native export password.
    pub password: Option<&'a SecretString>,
    /// KDBX key file contents.
    pub keyfile: Option<&'a [u8]>,
}

impl core::fmt::Debug for ImportOptions<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ImportOptions")
            .field("vault_id", &self.vault_id)
            .field("now", &self.now)
            .field("password", &self.password)
            .field("keyfile", &self.keyfile.map(|_| ".."))
            .finish()
    }
}

#[derive(Debug, Default)]
pub struct Imported {
    /// New items with fresh ids, assigned to [`ImportOptions::vault_id`].
    pub items: Vec<Item>,
    pub warnings: Vec<Warning>,
}

/// Output of a lossy export: file bytes plus what could not be written. `Debug` omits the bytes.
#[derive(Default)]
pub struct Exported {
    pub bytes: Zeroizing<Vec<u8>>,
    pub warnings: Vec<Warning>,
}

impl core::fmt::Debug for Exported {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Exported")
            .field("bytes", &format_args!("[{} bytes]", self.bytes.len()))
            .field("warnings", &self.warnings)
            .finish()
    }
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Malformed input. `reason` gives position or structure, never content.
    #[error("cannot read {format}: {reason}")]
    Parse { format: Format, reason: String },
    #[error("{format} is not supported: {reason}")]
    Unsupported {
        format: Format,
        reason: &'static str,
    },
    #[error("{0} needs a password")]
    PasswordRequired(Format),
    /// Wrong password or key file; not distinguished.
    #[error("wrong password or key file")]
    WrongPassword,
    /// The file demands more key-derivation memory or time than the import cap.
    #[error(
        "{0} key derivation cost is above the import limit; lower it in the source app and re-export"
    )]
    KdfLimit(Format),
    #[error(transparent)]
    Crypto(#[from] rs_pass_crypto::Error),
    #[error(transparent)]
    Model(#[from] rs_pass_model::Error),
}

pub type Result<T, E = Error> = core::result::Result<T, E>;

/// JSON and CSV input cap: parsed trees (CXF goes through `serde_json::Value`) grow to many
/// times the file size.
const MAX_TEXT_INPUT: usize = 64 * 1024 * 1024;

/// Parse `bytes` as `format`.
///
/// # Errors
/// [`Error::Parse`] on malformed input, [`Error::PasswordRequired`] / [`Error::WrongPassword`]
/// for encrypted sources, [`Error::KdfLimit`] for `KeePass` files above the KDF cost cap,
/// [`Error::Unsupported`] for variants outside scope (e.g. encrypted
/// Bitwarden exports).
pub fn import(format: Format, bytes: &[u8], options: &ImportOptions<'_>) -> Result<Imported> {
    crate::operation_log::run("import", format, || {
        let text = !matches!(
            format,
            Format::KeePass | Format::OnePassword | Format::RsPassNative
        );
        if text && bytes.len() > MAX_TEXT_INPUT {
            return Err(Error::Parse {
                format,
                reason: "file larger than 64 MiB".to_owned(),
            });
        }
        match format {
            Format::BitwardenJson => bitwarden::import(bytes, options),
            Format::BitwardenCsv
            | Format::ChromeCsv
            | Format::FirefoxCsv
            | Format::AppleCsv
            | Format::RsPassCsv => csv_import::import(format, bytes, options),
            Format::KeePass => kdbx::import(bytes, options),
            Format::OnePassword => onepux::import(bytes, options),
            Format::RsPassNative => native::import(bytes, options),
            Format::Cxf => cxf::import(bytes, options),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn import_options_debug_omits_secrets() {
        let password = SecretString::from("hunter2-password");
        let options = ImportOptions {
            vault_id: VaultId::new_random(),
            now: Timestamp(0),
            password: Some(&password),
            keyfile: Some(b"keyfile-secret-bytes"),
        };
        let debug = format!("{options:?}");
        assert!(!debug.contains("hunter2"), "{debug}");
        assert!(!debug.contains("107, 101, 121"), "{debug}");
        assert!(debug.contains("keyfile: Some(\"..\")"), "{debug}");
    }
}
