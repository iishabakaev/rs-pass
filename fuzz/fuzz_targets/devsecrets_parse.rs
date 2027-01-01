#![no_main]

use libfuzzer_sys::fuzz_target;
use rs_pass_crypto::{DataKey, UserPublicKey};
use rs_pass_devsecrets::{Error, Format, KeyRing, Result, decrypt, recipients};
use rs_pass_model::VaultId;
use zeroize::Zeroizing;

/// A device with no keys: every unwrap fails, parsing still runs.
struct NoKeys;

impl KeyRing for NoKeys {
    fn vault_id(&self) -> Option<VaultId> {
        None
    }
    fn wrap_for_vault(&self, _: &DataKey, _: &[u8; 16]) -> Result<(VaultId, u32, Vec<u8>)> {
        Err(Error::NoRecipient)
    }
    fn unwrap_from_vault(&self, _: VaultId, _: u32, _: &[u8], _: &[u8; 16]) -> Result<DataKey> {
        Err(Error::NoRecipient)
    }
    fn user(&self) -> Option<UserPublicKey> {
        None
    }
    fn open_for_user(&self, _: &[u8], _: &[u8; 16]) -> Result<DataKey> {
        Err(Error::NoRecipient)
    }
    fn resolve(&self, reference: &str) -> Result<Zeroizing<String>> {
        Err(Error::Reference(reference.to_owned()))
    }
}

fuzz_target!(|data: &[u8]| {
    for format in [Format::Json, Format::Yaml, Format::Toml, Format::Env, Format::Ini, Format::Binary] {
        let _ = recipients(data, format);
        let _ = decrypt(data, format, &NoKeys, false);
    }
});
