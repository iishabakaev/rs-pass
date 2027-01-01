//! Selected-vault keys and bounded, opt-in references from open local vaults; never syncs.

use std::cell::Cell;

use rs_pass_crypto::{DataKey, UserPublicKey};
use rs_pass_devsecrets::{Error, KeyRing, Result};
use rs_pass_model::{Reference, VaultId};
use rs_pass_vault::Vault;
use zeroize::Zeroizing;

pub(super) struct VaultRing<'a> {
    pub vault: &'a Vault,
    reference_vaults: &'a [Vault],
    remaining_bytes: Cell<usize>,
    remaining_references: Cell<usize>,
}

impl<'a> VaultRing<'a> {
    pub(super) fn new(vault: &'a Vault) -> Self {
        Self {
            vault,
            reference_vaults: &[],
            remaining_bytes: Cell::new(16 * 1024 * 1024),
            remaining_references: Cell::new(4096),
        }
    }

    pub(super) fn with_reference_vaults(vault: &'a Vault, vaults: &'a [Vault]) -> Self {
        Self {
            reference_vaults: vaults,
            ..Self::new(vault)
        }
    }

    fn reference_vault(&self, text: &str) -> Option<&Vault> {
        let reference = Reference::parse(text)?;
        if reference.vault == "-" || reference.vault.parse().ok() == Some(self.vault.id()) {
            return Some(self.vault);
        }
        let id = reference.vault.parse::<VaultId>().ok()?;
        self.reference_vaults
            .iter()
            .find(|v| v.id() == id)
            .filter(|v| v.archived_to().is_ok_and(|to| to.is_none()))
    }
}

impl KeyRing for VaultRing<'_> {
    fn vault_id(&self) -> Option<VaultId> {
        Some(self.vault.id())
    }

    fn wrap_for_vault(&self, key: &DataKey, file_id: &[u8; 16]) -> Result<(VaultId, u32, Vec<u8>)> {
        let (epoch, blob) = self
            .vault
            .wrap_data_key(key, file_id)
            .map_err(|_| Error::NoRecipient)?;
        Ok((self.vault.id(), epoch, blob))
    }

    fn unwrap_from_vault(
        &self,
        vault: VaultId,
        epoch: u32,
        blob: &[u8],
        file_id: &[u8; 16],
    ) -> Result<DataKey> {
        self.vault
            .unwrap_data_key(vault, epoch, blob, file_id)
            .map_err(|_| Error::NoRecipient)
    }

    fn user(&self) -> Option<UserPublicKey> {
        self.vault.user_public_key().ok()
    }

    fn open_for_user(&self, blob: &[u8], file_id: &[u8; 16]) -> Result<DataKey> {
        self.vault
            .open_user_data_key(blob, file_id)
            .map_err(|_| Error::NoRecipient)
    }

    fn resolve(&self, reference: &str) -> Result<Zeroizing<String>> {
        // Empty values still cost an item read; bound lookup count independently of bytes.
        self.remaining_references.set(
            self.remaining_references
                .get()
                .checked_sub(1)
                .ok_or_else(|| Error::Reference(String::new()))?,
        );
        // Bound cumulative expansion before copying each value; never put a reference in errors.
        let value = self
            .reference_vault(reference)
            .ok_or_else(|| Error::Reference(String::new()))?
            .read_reference(reference, self.remaining_bytes.get())
            .ok()
            .flatten()
            .ok_or_else(|| Error::Reference(String::new()))?;
        self.remaining_bytes
            .set(self.remaining_bytes.get() - value.len());
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use secrecy::SecretString;

    use super::*;
    use crate::commands::tests::{PASSWORD, login, session};
    use crate::commands::{items, vault, vaults};

    #[test]
    fn references_across_vaults_share_budgets_and_fail_without_reference_payload()
    -> crate::error::CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        vault::create(&s, &SecretString::from(PASSWORD))?;
        let item = items::create(&s, &login(Some("12345678")))?;
        let other: VaultId = vaults::add(&s, "Deployment")?.id.parse().expect("vault id");
        let second = items::create_in(&s, &login(Some("abcdefgh")), Some(&other.to_string()))?;
        let reference = format!("rs-pass://-/{item}/password");
        s.with_account(|account| {
            let other_vault = account.vault(other).expect("other vault");
            let mut other_item = other_vault.get(second.parse().expect("item id"))?;
            other_item.notes = Some(rs_pass_model::SecretText::from(String::new()));
            other_vault.put(other_item)?;
            let v = account.personal();
            let mut empty = v.get(item.parse().expect("item id"))?;
            empty.notes = Some(rs_pass_model::SecretText::from(String::new()));
            v.put(empty)?;
            let v = &account.vaults()[0];
            let ring = VaultRing {
                vault: v,
                reference_vaults: account.vaults(),
                remaining_bytes: Cell::new(15),
                remaining_references: Cell::new(3),
            };
            assert_eq!(
                ring.resolve(&reference).expect("first").as_str(),
                "12345678"
            );
            let other_reference = format!("rs-pass://{other}/{second}/password");
            assert!(
                matches!(ring.resolve(&other_reference), Err(Error::Reference(text)) if text.is_empty())
            );
            assert_eq!(ring.remaining_bytes.get(), 7);
            let ring = VaultRing {
                vault: v,
                reference_vaults: account.vaults(),
                remaining_bytes: Cell::new(0),
                remaining_references: Cell::new(1),
            };
            let reference = format!("rs-pass://-/{item}/notes");
            assert_eq!(ring.resolve(&reference).expect("empty notes").as_str(), "");
            let second = format!("rs-pass://{other}/{second}/notes");
            assert!(
                matches!(ring.resolve(&second), Err(Error::Reference(text)) if text.is_empty())
            );
            Ok(())
        })
    }
}
