//! FFI surface through its Rust API. Shared fixture: an account with one personal vault.

mod ffi {
    mod account;
    mod counter_fields;
    mod otp;
    mod passkey;
    mod save;
    mod travel;
}

use rs_pass_ffi::{FfiError, Target, UnlockedAccount};
use rs_pass_model::{Item, ItemId, ItemKind, Login, SecretText, Timestamp, UrlMatch, UrlRule};
use rs_pass_vault::Vault;
use secrecy::SecretString;

pub(crate) type TestResult = Result<(), Box<dyn std::error::Error>>;

pub(crate) struct Account {
    dir: tempfile::TempDir,
    kek: zeroize::Zeroizing<[u8; 32]>,
}

impl Account {
    /// Personal vault holding `items`; their `vault_id` is set by the vault.
    pub(crate) fn with(items: Vec<Item>) -> Result<Self, Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("vault.rspass");
        let (mut vault, _) = Vault::create_for_tests(&path, &SecretString::from("pw"))?;
        for item in items {
            vault.put(item)?;
        }
        let kek = vault.kek().to_bytes();
        Ok(Self { dir, kek })
    }

    pub(crate) fn data(&self) -> &str {
        self.dir.path().to_str().unwrap_or_default()
    }

    pub(crate) fn unlocked(&self) -> Result<UnlockedAccount, FfiError> {
        UnlockedAccount::with_kek(self.data().into(), self.kek.to_vec())
    }

    /// Fresh read of an item from the vault file.
    pub(crate) fn item(&self, id: &str) -> Result<Item, Box<dyn std::error::Error>> {
        let vault = Vault::unlock_with_key(
            &self.dir.path().join("vault.rspass"),
            &rs_pass_crypto::Kek::from_bytes(&self.kek),
        )?;
        Ok(vault.get(id.parse()?)?)
    }
}

pub(crate) fn login(title: &str, url: &str, username: &str, password: &str) -> Item {
    Item {
        id: ItemId::new_random(),
        vault_id: rs_pass_model::VaultId::new_random(),
        title: title.into(),
        tags: Vec::new(),
        favorite: false,
        notes: None,
        custom: Vec::new(),
        created: Timestamp(1),
        modified: Timestamp(1),
        deleted_at: None,
        attachments: rs_pass_model::Attachments::default(),
        kind: ItemKind::Login(Login {
            urls: vec![UrlMatch {
                url: url.into(),
                rule: UrlRule::Domain,
            }],
            username: Some(username.into()),
            password: Some(SecretText::from(password.to_owned())),
            ..Login::default()
        }),
    }
}

pub(crate) fn web(url: &str) -> Target {
    Target::Web { url: url.into() }
}
