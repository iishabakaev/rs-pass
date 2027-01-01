//! Item kinds: CLI names and fields (the model field table plus CLI-only names).

use anyhow::Context as _;
use clap::ValueEnum;
use rs_pass_model::{FieldKey, ItemKind, ItemType, Login, SecretText, Totp};

use crate::field::{self, Field, FieldValue};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum KindArg {
    Login,
    Note,
    Card,
    Identity,
    Totp,
    #[value(name = "ssh_key", alias = "ssh-key")]
    SshKey,
    #[value(name = "age_key", alias = "age-key")]
    AgeKey,
    #[value(name = "openbao_credential", alias = "openbao-credential")]
    OpenbaoCredential,
    #[value(name = "bank_account", alias = "bank-account")]
    BankAccount,
    #[value(name = "software_license", alias = "software-license")]
    SoftwareLicense,
    #[value(name = "crypto_wallet", alias = "crypto-wallet")]
    CryptoWallet,
    #[value(name = "api_credential", alias = "api-credential")]
    ApiCredential,
    Wifi,
    #[value(name = "id_document", alias = "id-document")]
    IdDocument,
}

impl KindArg {
    pub(crate) const fn item_type(self) -> ItemType {
        match self {
            Self::Login => ItemType::Login,
            Self::Note => ItemType::Note,
            Self::Card => ItemType::Card,
            Self::Identity => ItemType::Identity,
            Self::Totp => ItemType::Totp,
            Self::SshKey => ItemType::SshKey,
            Self::AgeKey => ItemType::AgeKey,
            Self::OpenbaoCredential => ItemType::OpenbaoCredential,
            Self::BankAccount => ItemType::BankAccount,
            Self::SoftwareLicense => ItemType::SoftwareLicense,
            Self::CryptoWallet => ItemType::CryptoWallet,
            Self::Wifi => ItemType::Wifi,
            Self::IdDocument => ItemType::IdDocument,
            Self::ApiCredential => ItemType::ApiCredential,
        }
    }
}

pub(crate) const fn name(item_type: ItemType) -> &'static str {
    match item_type {
        ItemType::Login => "login",
        ItemType::Note => "note",
        ItemType::Card => "card",
        ItemType::Identity => "identity",
        ItemType::Totp => "totp",
        ItemType::SshKey => "ssh_key",
        ItemType::AgeKey => "age_key",
        ItemType::OpenbaoCredential => "openbao_credential",
        ItemType::BankAccount => "bank_account",
        ItemType::SoftwareLicense => "software_license",
        ItemType::CryptoWallet => "crypto_wallet",
        ItemType::Wifi => "wifi",
        ItemType::IdDocument => "id_document",
        ItemType::ApiCredential => "api_credential",
    }
}

/// CLI name of a model field: the TOTP seed is `otpauth` on logins and TOTP items.
fn cli_name(key: &'static str) -> &'static str {
    match key {
        "totp" | "uri" => "otpauth",
        key => key,
    }
}

fn key_named(item_type: ItemType, name: &str) -> Option<FieldKey> {
    item_type
        .field_keys()
        .iter()
        .copied()
        .find(|k| cli_name(k.key) == name)
}

/// Fields in display and prompt order; a note's body and an identity's title (`name_title`,
/// not in the model table) lead.
pub(crate) fn fields(kind: &ItemKind) -> Vec<Field<'_>> {
    let mut out = match kind {
        ItemKind::Note(n) => vec![Field::of("body", &n.body)],
        ItemKind::Identity(i) => vec![Field::of("name_title", &i.title)],
        _ => Vec::new(),
    };
    out.extend(
        kind.fields()
            .into_iter()
            .map(|(key, value)| Field::model(cli_name(key.key), key, value)),
    );
    out
}

/// `name` is normalized ([`field::normalize`]).
pub(crate) fn has_field(kind: &ItemKind, name: &str) -> bool {
    matches!(
        (kind, name),
        (ItemKind::Note(_), "body") | (ItemKind::Identity(_), "name_title")
    ) || key_named(kind.item_type(), name).is_some()
}

/// Set a field of [`has_field`] by name; `None` clears it.
///
/// # Errors
/// Unknown field for this item kind.
pub(crate) fn set(kind: &mut ItemKind, name: &str, value: Option<String>) -> anyhow::Result<()> {
    match kind {
        ItemKind::Note(n) if name == "body" => n.body.write(value),
        ItemKind::Identity(i) if name == "name_title" => i.title.write(value),
        _ => {
            let key =
                key_named(kind.item_type(), name).with_context(|| format!("no field {name:?}"))?;
            let value = field::input(key, kind.field(key.key), value);
            kind.set_field(key.key, value)?;
        }
    }
    Ok(())
}

/// `otpauth://` URI of a login or TOTP item.
pub(crate) fn otpauth(kind: &ItemKind) -> Option<&SecretText> {
    match kind {
        ItemKind::Login(Login { totp, .. }) => totp.as_ref(),
        ItemKind::Totp(Totp { uri, .. }) => Some(uri).filter(|u| !u.expose().is_empty()),
        _ => None,
    }
}

/// Normalize TOTP seeds (bare base32 becomes an `otpauth://` URI) and check they parse;
/// TOTP issuer/account are copies of the URI's.
///
/// # Errors
/// Invalid `otpauth://` URI or secret (message never contains either).
pub(crate) fn validate(kind: &mut ItemKind) -> anyhow::Result<()> {
    match kind {
        ItemKind::Totp(totp) => {
            anyhow::ensure!(!totp.uri.expose().is_empty(), "otpauth URI is required");
            let uri =
                rs_pass_otp::normalize(&totp.uri, totp.issuer.as_deref(), totp.account.as_deref())?;
            let parsed = rs_pass_otp::parse_uri(uri)?;
            totp.issuer = parsed.issuer;
            totp.account = parsed.account;
            totp.uri = parsed.uri;
        }
        ItemKind::Login(Login {
            totp: Some(uri),
            username,
            ..
        }) => {
            *uri = rs_pass_otp::normalize(uri, None, username.as_deref())?;
        }
        _ => {}
    }
    Ok(())
}
