//! Save-login prompt (`docs/tech/browser-extension.md` § Saving logins): check a submitted
//! username and password against the vault, then save or update.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// A password typed into a page, on its way to the vault. `Debug` never shows it.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Password(pub Zeroizing<String>);

impl std::fmt::Debug for Password {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Password(..)")
    }
}

/// What the prompt offers for a submitted login.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoginAction {
    /// No login for this site and username: offer to save a new one.
    Save,
    /// A login for this site and username with another password: offer to update it.
    Update,
    /// Already stored as typed, or only in vaults this account cannot write: no prompt.
    None,
    /// No login for this site, but one of another site with this username and password:
    /// offer to add the site to it.
    AddSite,
}

/// Vault a new login can go to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultChoice {
    pub id: String,
    pub name: String,
    pub personal: bool,
}

/// `login_check` result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginCheck {
    pub action: LoginAction,
    /// Exact target and non-secret signed record version for Update and Add site.
    pub vault_id: Option<String>,
    pub revision: Option<String>,
    /// The login to update or add the site to (`update`, `add_site`).
    pub item_id: Option<String>,
    /// Its title (`update`, `add_site`).
    pub title: Option<String>,
    /// Writable vaults, personal first (`save`, `add_site`: for a new login instead).
    pub vaults: Vec<VaultChoice>,
}

/// `login_save` result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginSaved {
    pub id: String,
}

#[cfg(test)]
mod tests {
    use crate::{Call, Request};

    #[test]
    fn login_requests_parse_and_never_show_the_password() -> serde_json::Result<()> {
        let json = br#"{"id":3,"method":"login_save","params":{"username":"ann",
            "password":"hunter2","url":"https://shop.test/","vault":"v1"}}"#;
        let request: Request = serde_json::from_slice(json)?;
        let Call::LoginSave {
            password, item_id, ..
        } = &request.call
        else {
            panic!("login_save");
        };
        assert_eq!((password.0.as_str(), item_id), ("hunter2", &None));
        assert!(!format!("{request:?}").contains("hunter2"));
        Ok(())
    }
}
