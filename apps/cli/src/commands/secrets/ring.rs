//! Unlocked vault as a dev-secrets key ring; `rs-pass://vault/item/field` references.

use rs_pass_crypto::{DataKey, UserPublicKey};
use rs_pass_devsecrets::{Error, KeyRing, Result};
use rs_pass_model::VaultId;
use rs_pass_vault::{Scope, Vault};
use secrecy::ExposeSecret;
use zeroize::Zeroizing;

use crate::commands::get::field_value;
use crate::commands::reference_log::{self, Source, Stage};
use crate::lookup::resolve;

pub(crate) struct VaultRing<'a>(pub(crate) &'a Vault);

/// Vault-side failures (other vault, unknown epoch, wrong key) all mean "not openable here".
fn crypto(_: &rs_pass_vault::Error) -> Error {
    Error::NoRecipient
}

/// `%XX` escapes (for `/` in titles).
fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        let hex = bytes
            .get(i + 1..i + 3)
            .and_then(|h| core::str::from_utf8(h).ok());
        if let (b'%', Some(v)) = (b, hex.and_then(|h| u8::from_str_radix(h, 16).ok())) {
            out.push(v);
            i += 3;
        } else {
            out.push(b);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Value of `rs-pass://<vault id>/<item id or title>/<field>` from `vault`.
pub(crate) fn read_reference(vault: &Vault, reference: &str) -> anyhow::Result<Zeroizing<String>> {
    reference_log::run(Source::Local, Stage::Resolve, || {
        let rest = reference
            .strip_prefix("rs-pass://")
            .ok_or_else(|| anyhow::anyhow!("not an rs-pass:// reference"))?;
        let mut parts = rest.splitn(3, '/');
        let (Some(vault_part), Some(item), Some(field)) =
            (parts.next(), parts.next(), parts.next())
        else {
            anyhow::bail!("reference must be rs-pass://<vault>/<item>/<field>");
        };
        if vault_part != "-" && vault_part.parse::<VaultId>().ok() != Some(vault.id()) {
            anyhow::bail!(
                "reference points to another vault ({vault_part}); this vault is {}",
                vault.id()
            );
        }
        let item = vault.get(resolve(vault, &percent_decode(item), Scope::Active)?)?;
        let value = field_value(&item, &percent_decode(field))?;
        Ok(Zeroizing::new(value.expose_secret().to_owned()))
    })
}

impl KeyRing for VaultRing<'_> {
    fn vault_id(&self) -> Option<VaultId> {
        Some(self.0.id())
    }

    fn wrap_for_vault(&self, key: &DataKey, file_id: &[u8; 16]) -> Result<(VaultId, u32, Vec<u8>)> {
        let (epoch, blob) = self.0.wrap_data_key(key, file_id).map_err(|e| crypto(&e))?;
        Ok((self.0.id(), epoch, blob))
    }

    fn unwrap_from_vault(
        &self,
        vault: VaultId,
        epoch: u32,
        blob: &[u8],
        file_id: &[u8; 16],
    ) -> Result<DataKey> {
        self.0
            .unwrap_data_key(vault, epoch, blob, file_id)
            .map_err(|e| crypto(&e))
    }

    fn user(&self) -> Option<UserPublicKey> {
        self.0.user_public_key().ok()
    }

    fn open_for_user(&self, blob: &[u8], file_id: &[u8; 16]) -> Result<DataKey> {
        self.0
            .open_user_data_key(blob, file_id)
            .map_err(|e| crypto(&e))
    }

    fn resolve(&self, reference: &str) -> Result<Zeroizing<String>> {
        read_reference(self.0, reference).map_err(|_| Error::Reference(reference.to_owned()))
    }
}
