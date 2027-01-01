//! Type-specific fields per `docs/product/item-types.md`.

use minicbor::{CborLen, Decode, Encode};

use crate::{ItemId, Passkey, SecretText, Timestamp};

#[derive(Debug, Clone, Encode, Decode, CborLen)]
pub enum ItemKind {
    #[n(0)]
    Login(#[n(0)] Login),
    #[n(1)]
    Note(#[n(0)] Note),
    #[n(2)]
    Card(#[n(0)] Card),
    #[n(3)]
    Identity(#[n(0)] Box<Identity>),
    #[n(4)]
    Totp(#[n(0)] Totp),
    #[n(5)]
    SshKey(#[n(0)] SshKey),
    #[n(6)]
    AgeKey(#[n(0)] AgeKey),
    #[n(7)]
    OpenbaoCredential(#[n(0)] OpenbaoCredential),
    #[n(8)]
    BankAccount(#[n(0)] BankAccount),
    #[n(9)]
    SoftwareLicense(#[n(0)] SoftwareLicense),
    #[n(10)]
    CryptoWallet(#[n(0)] CryptoWallet),
    #[n(11)]
    ApiCredential(#[n(0)] ApiCredential),
    #[n(12)]
    Wifi(#[n(0)] Wifi),
    #[n(13)]
    IdDocument(#[n(0)] IdDocument),
}

/// Kind discriminant, readable from the index tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Encode, Decode, CborLen)]
#[cbor(index_only)]
pub enum ItemType {
    #[n(0)]
    Login,
    #[n(1)]
    Note,
    #[n(2)]
    Card,
    #[n(3)]
    Identity,
    #[n(4)]
    Totp,
    #[n(5)]
    SshKey,
    #[n(6)]
    AgeKey,
    #[n(7)]
    OpenbaoCredential,
    #[n(8)]
    BankAccount,
    #[n(9)]
    SoftwareLicense,
    #[n(10)]
    CryptoWallet,
    #[n(11)]
    ApiCredential,
    #[n(12)]
    Wifi,
    #[n(13)]
    IdDocument,
}

impl ItemKind {
    #[must_use]
    pub const fn item_type(&self) -> ItemType {
        match self {
            Self::Login(_) => ItemType::Login,
            Self::Note(_) => ItemType::Note,
            Self::Card(_) => ItemType::Card,
            Self::Identity(_) => ItemType::Identity,
            Self::Totp(_) => ItemType::Totp,
            Self::SshKey(_) => ItemType::SshKey,
            Self::AgeKey(_) => ItemType::AgeKey,
            Self::OpenbaoCredential(_) => ItemType::OpenbaoCredential,
            Self::BankAccount(_) => ItemType::BankAccount,
            Self::SoftwareLicense(_) => ItemType::SoftwareLicense,
            Self::CryptoWallet(_) => ItemType::CryptoWallet,
            Self::Wifi(_) => ItemType::Wifi,
            Self::IdDocument(_) => ItemType::IdDocument,
            Self::ApiCredential(_) => ItemType::ApiCredential,
        }
    }

    /// Empty value of `item_type`: optional fields unset, required ones empty.
    #[must_use]
    pub fn blank(item_type: ItemType) -> Self {
        let empty = || SecretText::from(String::new());
        match item_type {
            ItemType::Login => Self::Login(Login::default()),
            ItemType::Note => Self::Note(Note { body: empty() }),
            ItemType::Card => Self::Card(Card::default()),
            ItemType::Identity => Self::Identity(Box::default()),
            ItemType::Totp => Self::Totp(Totp {
                uri: empty(),
                issuer: None,
                account: None,
            }),
            ItemType::SshKey => Self::SshKey(SshKey {
                private_key: empty(),
                public_key: String::new(),
                fingerprint: String::new(),
                algorithm: String::new(),
                passphrase: None,
                hosts: Vec::new(),
            }),
            ItemType::AgeKey => Self::AgeKey(AgeKey {
                identity: empty(),
                recipient: String::new(),
            }),
            ItemType::OpenbaoCredential => Self::OpenbaoCredential(OpenbaoCredential::default()),
            ItemType::BankAccount => Self::BankAccount(BankAccount::default()),
            ItemType::SoftwareLicense => Self::SoftwareLicense(SoftwareLicense::default()),
            ItemType::CryptoWallet => Self::CryptoWallet(CryptoWallet::default()),
            ItemType::Wifi => Self::Wifi(Wifi::default()),
            ItemType::IdDocument => Self::IdDocument(IdDocument::default()),
            ItemType::ApiCredential => Self::ApiCredential(ApiCredential::default()),
        }
    }
}

#[derive(Debug, Clone, Default, Encode, Decode, CborLen)]
#[cbor(map)]
pub struct Login {
    #[n(0)]
    pub urls: Vec<UrlMatch>,
    #[n(1)]
    pub username: Option<String>,
    #[n(2)]
    pub password: Option<SecretText>,
    /// `otpauth://` URI.
    #[n(3)]
    pub totp: Option<SecretText>,
    #[n(4)]
    pub password_history: Vec<PasswordHistoryEntry>,
    /// A login holding only passkeys is a standalone passkey.
    #[cbor(default)]
    #[n(5)]
    pub passkeys: Vec<Passkey>,
    /// Kept out of locked suggestions: its index tier is sealed under the item key, which the
    /// locked index does not hold (`docs/tech/crypto.md` § Mobile device keys).
    #[cbor(default, skip_if = "is_false")]
    #[n(6)]
    pub hide_while_locked: bool,
    /// Health findings the user dismissed for this login (`docs/product/health.md`).
    #[cbor(default, skip_if = "Vec::is_empty")]
    #[n(7)]
    pub dismissed: Vec<Dismissal>,
    /// Separate optional field so older readers can decode the login after dismissal.
    #[cbor(default, skip_if = "is_false")]
    #[n(8)]
    pub hide_passkey_upgrade: bool,
}

/// A health finding dismissed on one item; it stays dismissed until what it is about changes
/// (a login's password, a card's expiry).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode, CborLen)]
#[cbor(map)]
pub struct Dismissal {
    #[n(0)]
    pub finding: Finding,
    #[n(1)]
    pub at: crate::Timestamp,
}

/// Health finding kinds (`rs-pass-health`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Encode, Decode, CborLen)]
#[cbor(index_only)]
pub enum Finding {
    #[n(0)]
    Weak,
    #[n(1)]
    Reused,
    #[n(2)]
    Old,
    #[n(3)]
    MissingTwoFactor,
    #[n(4)]
    Breached,
    /// A login URL served over plain `http://`.
    #[n(5)]
    InsecureUrl,
    #[n(6)]
    CardExpiring,
    #[n(7)]
    CardExpired,
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "minicbor skip_if signature"
)]
fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode, CborLen)]
#[cbor(map)]
pub struct UrlMatch {
    #[n(0)]
    pub url: String,
    #[n(1)]
    pub rule: UrlRule,
}

/// How one login URL matches a page (`docs/product/item-types.md` § login,
/// `crates/autofill`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Encode, Decode, CborLen)]
#[cbor(index_only)]
pub enum UrlRule {
    /// Same registrable domain (base domain, Public Suffix List), any subdomain and port.
    #[default]
    #[n(0)]
    Domain,
    /// Same host and port.
    #[n(1)]
    Host,
    /// The whole URL, query included (fragment ignored).
    #[n(2)]
    Exact,
    /// Anchored regular expression over the whole page URL.
    #[n(3)]
    Regex,
    /// The page URL starts with this URL.
    #[n(4)]
    StartsWith,
    /// Kept on the item, never suggested or filled.
    #[n(5)]
    Never,
}

impl UrlRule {
    /// Name in CLI arguments and settings (`docs/product/cli.md`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Host => "host",
            Self::Exact => "exact",
            Self::Regex => "regex",
            Self::StartsWith => "starts-with",
            Self::Never => "never",
        }
    }

    /// Inverse of [`Self::name`]; `base-domain` is accepted for `domain`.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name.trim().to_ascii_lowercase().as_str() {
            "domain" | "base-domain" => Self::Domain,
            "host" => Self::Host,
            "exact" => Self::Exact,
            "regex" => Self::Regex,
            "starts-with" => Self::StartsWith,
            "never" => Self::Never,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Encode, Decode, CborLen)]
#[cbor(map)]
pub struct PasswordHistoryEntry {
    #[n(0)]
    pub password: SecretText,
    #[n(1)]
    pub replaced: Timestamp,
}

/// Markdown body.
#[derive(Debug, Clone, Encode, Decode, CborLen)]
#[cbor(map)]
pub struct Note {
    #[n(0)]
    pub body: SecretText,
}

#[derive(Debug, Clone, Default, Encode, Decode, CborLen)]
#[cbor(map)]
pub struct Card {
    #[n(0)]
    pub holder: Option<String>,
    #[n(1)]
    pub number: Option<SecretText>,
    #[n(2)]
    pub brand: Option<String>,
    /// `MM/YYYY`.
    #[n(3)]
    pub expiry: Option<String>,
    #[n(4)]
    pub cvv: Option<SecretText>,
    #[n(5)]
    pub pin: Option<SecretText>,
    #[n(6)]
    pub billing_address: Option<ItemId>,
    /// Health findings the user dismissed for this card.
    #[cbor(default, skip_if = "Vec::is_empty")]
    #[n(7)]
    pub dismissed: Vec<Dismissal>,
}

impl Card {
    /// Last four digits of the number, for the index tier.
    #[must_use]
    pub fn last4(&self) -> Option<String> {
        let digits: Vec<char> = self
            .number
            .as_ref()?
            .expose()
            .chars()
            .filter(char::is_ascii_digit)
            .collect();
        let start = digits.len().checked_sub(4)?;
        Some(digits.get(start..)?.iter().collect())
    }
}

#[derive(Debug, Clone, Default, Encode, Decode, CborLen)]
#[cbor(map)]
pub struct Identity {
    #[n(0)]
    pub title: Option<String>,
    #[n(1)]
    pub first_name: Option<String>,
    #[n(2)]
    pub middle_name: Option<String>,
    #[n(3)]
    pub last_name: Option<String>,
    #[n(4)]
    pub email: Option<String>,
    #[n(5)]
    pub phone: Option<String>,
    #[n(6)]
    pub company: Option<String>,
    /// ISO 8601 date.
    #[n(7)]
    pub birth_date: Option<String>,
    #[n(8)]
    pub address: Option<Address>,
}

#[derive(Debug, Clone, Default, Encode, Decode, CborLen)]
#[cbor(map)]
pub struct Address {
    #[n(0)]
    pub street: Option<String>,
    #[n(1)]
    pub city: Option<String>,
    #[n(2)]
    pub region: Option<String>,
    #[n(3)]
    pub postal_code: Option<String>,
    /// ISO 3166-1 alpha-2.
    #[n(4)]
    pub country: Option<String>,
}

impl Address {
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.street.is_none()
            && self.city.is_none()
            && self.region.is_none()
            && self.postal_code.is_none()
            && self.country.is_none()
    }
}

/// Standalone one-time-password item. The `otpauth://` URI is the source of
/// truth (secret, algorithm, digits, period); issuer and account are copies for display.
#[derive(Debug, Clone, Encode, Decode, CborLen)]
#[cbor(map)]
pub struct Totp {
    #[n(0)]
    pub uri: SecretText,
    #[n(1)]
    pub issuer: Option<String>,
    #[n(2)]
    pub account: Option<String>,
}

/// Stored only in M1; agent use in `docs/product/ssh.md`.
#[derive(Debug, Clone, Encode, Decode, CborLen)]
#[cbor(map)]
pub struct SshKey {
    /// OpenSSH PEM.
    #[n(0)]
    pub private_key: SecretText,
    #[n(1)]
    pub public_key: String,
    #[n(2)]
    pub fingerprint: String,
    #[n(3)]
    pub algorithm: String,
    #[n(4)]
    pub passphrase: Option<SecretText>,
    #[n(5)]
    pub hosts: Vec<String>,
}

#[derive(Debug, Clone, Encode, Decode, CborLen)]
#[cbor(map)]
pub struct AgeKey {
    /// `AGE-SECRET-KEY-...`.
    #[n(0)]
    pub identity: SecretText,
    #[n(1)]
    pub recipient: String,
}

#[derive(Debug, Clone, Default, Encode, Decode, CborLen)]
#[cbor(map)]
pub struct OpenbaoCredential {
    #[n(0)]
    pub address: String,
    #[n(1)]
    pub namespace: Option<String>,
    #[n(2)]
    pub token: Option<SecretText>,
    #[n(3)]
    pub role_id: Option<String>,
    #[n(4)]
    pub secret_id: Option<SecretText>,
    #[n(5)]
    pub unseal_share: Option<SecretText>,
    #[n(6)]
    pub recovery_share: Option<SecretText>,
}

#[derive(Debug, Clone, Default, Encode, Decode, CborLen)]
#[cbor(map)]
pub struct BankAccount {
    #[n(0)]
    pub holder: Option<String>,
    #[n(1)]
    pub iban: Option<SecretText>,
    #[n(2)]
    pub account: Option<SecretText>,
    #[n(3)]
    pub bic: Option<String>,
    #[n(4)]
    pub routing: Option<String>,
    #[n(5)]
    pub pin: Option<SecretText>,
}

#[derive(Debug, Clone, Default, Encode, Decode, CborLen)]
#[cbor(map)]
pub struct SoftwareLicense {
    #[n(0)]
    pub product: Option<String>,
    #[n(1)]
    pub key: Option<SecretText>,
    #[n(2)]
    pub licensee: Option<String>,
    #[n(3)]
    pub version: Option<String>,
    #[n(4)]
    pub purchased: Option<String>,
}

#[derive(Debug, Clone, Default, Encode, Decode, CborLen)]
#[cbor(map)]
pub struct CryptoWallet {
    #[n(0)]
    pub seed_phrase: Option<SecretText>,
    #[n(1)]
    pub address: Option<String>,
    #[n(2)]
    pub password: Option<SecretText>,
}

#[derive(Debug, Clone, Default, Encode, Decode, CborLen)]
#[cbor(map)]
pub struct ApiCredential {
    #[n(0)]
    pub key: Option<SecretText>,
    #[n(1)]
    pub secret: Option<SecretText>,
    #[n(2)]
    pub host: Option<String>,
    #[n(3)]
    pub expires: Option<String>,
}

#[derive(Debug, Clone, Default, Encode, Decode, CborLen)]
#[cbor(map)]
pub struct Wifi {
    #[n(0)]
    pub ssid: Option<String>,
    #[n(1)]
    pub password: Option<SecretText>,
    #[n(2)]
    pub security: Option<String>,
    #[n(3)]
    pub hidden: Option<bool>,
}

impl Wifi {
    /// CXF network security type. Preserve other names for transfer and display.
    #[must_use]
    pub fn security_type(&self) -> Option<&str> {
        let name = self.security.as_deref()?;
        Some(match name.to_ascii_lowercase().as_str() {
            "nopass" | "open" | "unsecured" => "unsecured",
            "wep" => "wep",
            "wpa" | "wpa-personal" => "wpa-personal",
            "wpa2" | "wpa2-personal" => "wpa2-personal",
            "wpa3" | "sae" | "wpa3-personal" => "wpa3-personal",
            _ => name,
        })
    }
}

#[derive(Debug, Clone, Default, Encode, Decode, CborLen)]
#[cbor(map)]
pub struct IdDocument {
    #[n(0)]
    pub kind: Option<String>,
    #[n(1)]
    pub number: Option<SecretText>,
    #[n(2)]
    pub issuer: Option<String>,
    #[n(3)]
    pub issued: Option<String>,
    #[n(4)]
    pub expires: Option<String>,
}
