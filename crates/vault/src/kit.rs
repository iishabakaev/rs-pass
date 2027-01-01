use std::fmt::Write as _;
use std::path::PathBuf;

use base32ct::{Base32UpperUnpadded, Encoding};
use rs_pass_crypto::SecretKey;
use rs_pass_model::{Timestamp, VaultId};
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use crate::{Error, Result};

/// Printed once at creation; the only copy of the Secret Key outside the device.
#[derive(Debug)]
pub struct EmergencyKit {
    pub secret_key: SecretKey,
    pub vault_id: VaultId,
    pub vault_path: PathBuf,
    pub created: Timestamp,
}

impl EmergencyKit {
    /// Plain-text kit: Secret Key, vault id, path, date, blank line for the password.
    #[must_use]
    pub fn to_text(&self) -> SecretString {
        let created = jiff::Timestamp::from_millisecond(self.created.0).map_or_else(
            |_| "unknown".to_owned(),
            |t| t.strftime("%Y-%m-%d %H:%M UTC").to_string(),
        );
        let secret_key = self.secret_key.to_text();
        let mut out = Zeroizing::new(String::with_capacity(1024));
        // Writing to a String cannot fail.
        let _ = write!(
            out,
            "rs-pass Emergency Kit\n\
             \n\
             Created:          {created}\n\
             Vault ID:         {id}\n\
             Vault file:       {path}\n\
             Secret Key:       {key}\n\
             Master password:  ________________________________\n\
             \n\
             Opening the vault on a new device needs both the Secret Key and the\n\
             master password. Nobody can recover either for you.\n\
             \n\
             - Print this kit or write it down; keep it offline in a safe place.\n\
             - Do not store it next to the vault file or in the same cloud folder.\n\
             - Write the master password by hand only if the kit stays in a safe.\n",
            id = self.vault_id,
            path = self.vault_path.display(),
            key = secret_key.expose_secret(),
        );
        SecretString::from(core::mem::take(&mut *out))
    }
}

/// The independently retained root of one V2 vault. It does not track freshness.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RootPinV2(pub(crate) [u8; 32]);

impl std::fmt::Debug for RootPinV2 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RootPinV2(..)")
    }
}

impl RootPinV2 {
    #[must_use]
    pub fn to_text(&self) -> String {
        format!("RP2-{}", Base32UpperUnpadded::encode_string(&self.0))
    }

    /// Read the exact Root Pin from a trusted copy of the kit.
    ///
    /// # Errors
    /// [`Error::Format`] on a missing prefix or noncanonical encoding.
    pub fn parse(text: &str) -> Result<Self> {
        let body = text.strip_prefix("RP2-").ok_or(Error::Format)?;
        let mut pin = Self([0; 32]);
        if body.len() != 52
            || Base32UpperUnpadded::decode(body, &mut pin.0).is_err()
            || pin.to_text() != text
        {
            return Err(Error::Format);
        }
        Ok(pin)
    }
}

/// Keep offline. The database is never a source for either unlock input.
pub struct EmergencyKitV2 {
    pub secret_key: SecretKey,
    pub pin: RootPinV2,
    pub vault_id: VaultId,
    pub vault_path: PathBuf,
    pub created: Timestamp,
}

impl std::fmt::Debug for EmergencyKitV2 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EmergencyKitV2(..)")
    }
}

impl EmergencyKitV2 {
    /// Escape the path so it cannot inject lines into the kit. Size the final
    /// allocation exactly before adding the secret, including conversion to str.
    #[must_use]
    pub fn to_text(&self) -> SecretString {
        let created = jiff::Timestamp::from_millisecond(self.created.0).map_or_else(
            |_| "unknown".to_owned(),
            |t| t.strftime("%Y-%m-%d %H:%M UTC").to_string(),
        );
        let prefix = format!(
            "rs-pass Emergency Kit V2\n\n\
             Created:          {created}\n\
             Vault ID:         {}\n\
             Vault file:       {}\n\
             Root Pin:         {}\n\
             Secret Key:       ",
            self.vault_id,
            self.vault_path.to_string_lossy().escape_debug(),
            self.pin.to_text()
        );
        let suffix = "\n\nKeep this kit offline, separate from the vault.\n\
                      Opening the vault requires both values and your master password.\n\
                      An older copy of the same vault has the same Root Pin.\n";
        let key = self.secret_key.to_text();
        let mut out = Zeroizing::new(String::with_capacity(
            prefix.len() + key.expose_secret().len() + suffix.len(),
        ));
        out.push_str(&prefix);
        out.push_str(key.expose_secret());
        out.push_str(suffix);
        SecretString::from(core::mem::take(&mut *out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kit_text_holds_secret_key_id_path_and_date() -> crate::Result<()> {
        let kit = EmergencyKit {
            secret_key: SecretKey::generate()?,
            vault_id: VaultId::new_random(),
            vault_path: PathBuf::from("/tmp/v.rspass"),
            created: Timestamp(1_760_000_000_000),
        };
        let text = kit.to_text();
        let text = text.expose_secret();
        assert!(text.contains(kit.secret_key.to_text().expose_secret()));
        assert!(text.contains(&kit.vault_id.to_string()));
        assert!(text.contains("/tmp/v.rspass"));
        assert!(text.contains("2025-10-09"));
        Ok(())
    }
}
