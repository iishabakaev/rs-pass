use rs_pass_import_export::{Format, ImportOptions, export_passkeys, import};
use rs_pass_model::{Attachments, Item, ItemKind, Login, Timestamp, VaultId};
use zeroize::Zeroizing;

use crate::{FfiError, Result, UnlockedAccount, policy::now_ms, vault_id};

#[uniffi::export]
impl UnlockedAccount {
    /// Collects active passkeys and login metadata from the chosen vault for platform exchange.
    ///
    /// # Errors
    /// The vault cannot be read or the passkeys cannot be encoded.
    pub fn export_passkey_exchange(&self, vault: &str) -> Result<Vec<u8>> {
        let id = vault_id(vault)?;
        let vaults = self.lock();
        let vault = vaults
            .iter()
            .find(|vault| vault.id() == id)
            .ok_or(FfiError::NotFound)?;
        let items = vault.active_passkey_items(None)?;
        let (mut exported, count) =
            export_passkeys(&items, Timestamp(now_ms())).map_err(|_| invalid_cxf())?;
        if count == 0 {
            return Err(FfiError::NoMatch);
        }
        Ok(std::mem::take(&mut *exported.bytes))
    }

    /// Import passkeys from the user-authorized exchange into a writable vault.
    ///
    /// # Errors
    /// Malformed CXF, an absent or read-only vault, or an unsuccessful vault write.
    pub fn import_passkey_exchange(&self, vault: &str, payload: Vec<u8>) -> Result<()> {
        let payload = Zeroizing::new(payload);
        let id = vault_id(vault)?;
        let items = passkey_items(id, &payload)?;
        let mut vaults = self.lock();
        let vault = vaults
            .iter_mut()
            .find(|vault| vault.id() == id)
            .ok_or(FfiError::NotFound)?;
        vault.import_new(items)?;
        Ok(())
    }
}

fn passkey_items(vault_id: VaultId, payload: &[u8]) -> Result<Vec<Item>> {
    let options = ImportOptions {
        vault_id,
        now: Timestamp(now_ms()),
        password: None,
        keyfile: None,
    };
    let mut items = import(Format::Cxf, payload, &options)
        .map_err(|_| invalid_cxf())?
        .items;
    items.retain_mut(|item| {
        let ItemKind::Login(login) = &mut item.kind else {
            return false;
        };
        if login.passkeys.is_empty() {
            return false;
        }
        *login = Login {
            urls: std::mem::take(&mut login.urls),
            username: login.username.take(),
            passkeys: std::mem::take(&mut login.passkeys),
            ..Login::default()
        };
        item.notes = None;
        item.custom.clear();
        item.tags.clear();
        item.favorite = false;
        item.attachments = Attachments::default();
        true
    });
    if items.is_empty() {
        return Err(FfiError::NoMatch);
    }
    Ok(items)
}

fn invalid_cxf() -> FfiError {
    FfiError::Invalid {
        reason: "credential exchange CXF".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use rs_pass_model::UrlRule;
    use rs_pass_vault::{Scope, Vault, new_login};
    use secrecy::SecretString;

    use super::*;
    use crate::PasskeyCreation;

    #[test]
    fn exchange_uses_live_passkeys_even_when_the_account_was_opened_first()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let (mut writer, _) = Vault::create_for_tests(
            &dir.path().join("vault.rspass"),
            &SecretString::from("test"),
        )?;
        let id = writer.id().to_string();
        let login = new_login("https://a.test", "ann", "test", None, UrlRule::Domain)
            .ok_or(FfiError::NoMatch)?;
        let original = login.id;
        writer.put(login)?;
        let open = || {
            UnlockedAccount::with_kek(
                dir.path().to_string_lossy().into_owned(),
                writer.kek().to_bytes().to_vec(),
            )
        };
        let account = open()?;
        let other = open()?;
        let create = |site: &str, item| {
            other.passkey_create(
                PasskeyCreation {
                    rp_id: site.into(),
                    user_name: "ann".into(),
                    user_handle: vec![1],
                    algorithms: vec![-7],
                    excluded_credential_ids: vec![],
                    user_verification_required: false,
                },
                Some(id.clone()),
                item,
            )
        };
        create("a.test", Some(original.to_string()))?;
        create("b.test", None)?;
        let exported = || -> Result<Vec<Item>> {
            let bytes = Zeroizing::new(account.export_passkey_exchange(&id)?);
            passkey_items(vault_id(&id)?, &bytes)
        };
        assert_eq!(exported()?.len(), 2);
        writer.trash(original)?;
        let active = exported()?;
        assert_eq!(active.len(), 1);
        assert!(matches!(&active[0].kind, ItemKind::Login(l) if l.passkeys[0].rp_id == "b.test"));
        writer.restore(original)?;
        let bytes = account.export_passkey_exchange(&id)?;
        account.import_passkey_exchange(&id, bytes)?;
        assert_eq!(exported()?.len(), 2);
        assert_eq!(writer.items(Scope::All)?.len(), 2);
        Ok(())
    }
}
