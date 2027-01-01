//! Serde model of `export.data`. Lenient: unknown keys ignored, missing keys default.

use serde::Deserialize;
use serde::de::{Deserializer, MapAccess, Visitor};
use zeroize::Zeroizing;

pub(super) type Secret = Zeroizing<String>;

#[derive(Deserialize, Default)]
#[serde(default)]
pub(super) struct Export {
    pub(super) accounts: Vec<Account>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub(super) struct Account {
    pub(super) vaults: Vec<Vault>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub(super) struct Vault {
    pub(super) attrs: VaultAttrs,
    pub(super) items: Vec<RawItem>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub(super) struct VaultAttrs {
    pub(super) name: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct RawItem {
    pub(super) fav_index: i64,
    pub(super) created_at: i64,
    pub(super) updated_at: i64,
    pub(super) state: Option<String>,
    pub(super) category_uuid: String,
    pub(super) details: Details,
    pub(super) overview: Overview,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct Details {
    pub(super) login_fields: Vec<LoginField>,
    pub(super) notes_plain: Option<Secret>,
    pub(super) password: Option<Secret>,
    pub(super) sections: Vec<Section>,
    pub(super) password_history: Vec<HistoryEntry>,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct LoginField {
    pub(super) value: Option<Secret>,
    pub(super) name: Option<String>,
    pub(super) field_type: Option<String>,
    pub(super) designation: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub(super) struct HistoryEntry {
    pub(super) value: Option<Secret>,
    pub(super) time: i64,
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub(super) struct Section {
    pub(super) title: Option<String>,
    pub(super) fields: Vec<Field>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub(super) struct Field {
    pub(super) title: Option<String>,
    pub(super) id: Option<String>,
    pub(super) guarded: bool,
    pub(super) value: FieldValue,
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub(super) struct Overview {
    pub(super) title: Option<String>,
    pub(super) url: Option<String>,
    pub(super) urls: Vec<OverviewUrl>,
    pub(super) tags: Vec<String>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub(super) struct OverviewUrl {
    pub(super) url: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
pub(super) enum Email {
    Plain(String),
    Object { email_address: Option<String> },
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub(super) struct AddressValue {
    pub(super) street: Option<String>,
    pub(super) city: Option<String>,
    pub(super) country: Option<String>,
    pub(super) zip: Option<String>,
    pub(super) state: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct SshKeyValue {
    pub(super) private_key: Option<Secret>,
    pub(super) metadata: SshKeyMetadata,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct SshKeyMetadata {
    pub(super) public_key: Option<String>,
    pub(super) fingerprint: Option<String>,
    pub(super) key_type: Option<String>,
}

/// One-key map `{ "<kind>": <value> }`. Unknown kinds keep a string value, if any.
#[derive(Default)]
pub(super) enum FieldValue {
    String(Secret),
    Concealed(Secret),
    Totp(Secret),
    Email(Option<String>),
    Phone(String),
    Url(String),
    Date(i64),
    MonthYear(i64),
    CardNumber(Secret),
    CardType(String),
    Address(AddressValue),
    SshKey(SshKeyValue),
    #[default]
    Unknown,
    Other(Secret),
}

impl<'de> Deserialize<'de> for FieldValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(FieldValueVisitor)
    }
}

pub(super) struct FieldValueVisitor;

impl<'de> Visitor<'de> for FieldValueVisitor {
    type Value = FieldValue;

    fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("a 1PUX field value map")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<FieldValue, A::Error> {
        let mut out = FieldValue::Unknown;
        while let Some(kind) = map.next_key::<String>()? {
            let value = match kind.as_str() {
                "string" => FieldValue::String(map.next_value()?),
                "concealed" => FieldValue::Concealed(map.next_value()?),
                "totp" => FieldValue::Totp(map.next_value()?),
                "email" => FieldValue::Email(match map.next_value::<Option<Email>>()? {
                    Some(Email::Plain(e)) => Some(e),
                    Some(Email::Object { email_address }) => email_address,
                    None => None,
                }),
                "phone" => FieldValue::Phone(map.next_value()?),
                "url" => FieldValue::Url(map.next_value()?),
                "date" => FieldValue::Date(map.next_value()?),
                "monthYear" => FieldValue::MonthYear(map.next_value()?),
                "creditCardNumber" => FieldValue::CardNumber(map.next_value()?),
                "creditCardType" => FieldValue::CardType(map.next_value()?),
                "address" => FieldValue::Address(map.next_value()?),
                "sshKey" => FieldValue::SshKey(map.next_value()?),
                _ => match map.next_value::<serde_json::Value>()? {
                    serde_json::Value::String(s) => FieldValue::Other(Zeroizing::new(s)),
                    _ => FieldValue::Unknown,
                },
            };
            if matches!(out, FieldValue::Unknown) {
                out = value;
            }
        }
        Ok(out)
    }
}
