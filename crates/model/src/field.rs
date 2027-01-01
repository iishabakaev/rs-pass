//! Type-specific fields addressed by key: the one table behind the desktop item view, CLI
//! `--field`/`--set` and the CSV export. `ui/src/features/items/types/kinds.ts` mirrors the keys
//! (checked by a desktop test). Keys are the struct field names; an identity's address fields are
//! flattened into it. Accessors only: callers parse, trim and validate.

use core::convert::identity;

use crate::{
    AgeKey, ApiCredential, BankAccount, Card, CryptoWallet, Error, IdDocument, Identity, ItemKind,
    ItemType, Login, OpenbaoCredential, Result, SecretText, SoftwareLicense, SshKey, Totp,
    UrlMatch, Wifi,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldKind {
    Text,
    List,
    /// Login websites with their match rules.
    Urls,
    Secret,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldKey {
    pub key: &'static str,
    pub kind: FieldKind,
    /// Never unset (`String`, `SecretText`, lists): clearing stores an empty value.
    pub required: bool,
}

impl FieldKey {
    #[must_use]
    pub const fn secret(self) -> bool {
        matches!(self.kind, FieldKind::Secret)
    }
}

/// Stored value of one field; `None` = optional field unset.
#[derive(Debug, Clone, Copy)]
pub enum FieldRef<'a> {
    Text(Option<&'a str>),
    List(&'a [String]),
    Urls(&'a [UrlMatch]),
    Secret(Option<&'a SecretText>),
}

impl FieldRef<'_> {
    const fn unset(kind: FieldKind) -> Self {
        match kind {
            FieldKind::Text => Self::Text(None),
            FieldKind::List => Self::List(&[]),
            FieldKind::Urls => Self::Urls(&[]),
            FieldKind::Secret => Self::Secret(None),
        }
    }
}

/// New value of one field; `None` clears (a required field stores an empty value).
#[derive(Debug)]
pub enum FieldInput {
    Text(Option<String>),
    List(Vec<String>),
    Urls(Vec<UrlMatch>),
    Secret(Option<SecretText>),
}

impl FieldInput {
    const fn kind(&self) -> FieldKind {
        match self {
            Self::Text(_) => FieldKind::Text,
            Self::List(_) => FieldKind::List,
            Self::Urls(_) => FieldKind::Urls,
            Self::Secret(_) => FieldKind::Secret,
        }
    }
}

impl ItemType {
    /// Every item type, in record discriminant order.
    pub const ALL: [Self; 14] = [
        Self::Login,
        Self::Note,
        Self::Card,
        Self::Identity,
        Self::Totp,
        Self::SshKey,
        Self::AgeKey,
        Self::OpenbaoCredential,
        Self::BankAccount,
        Self::SoftwareLicense,
        Self::CryptoWallet,
        Self::ApiCredential,
        Self::Wifi,
        Self::IdDocument,
    ];

    /// Fields of this type in display order. A note has none: its body is the item notes.
    #[must_use]
    pub const fn field_keys(self) -> &'static [FieldKey] {
        match self {
            Self::Login => Login::KEYS,
            Self::Note => &[],
            Self::Card => Card::KEYS,
            Self::Identity => Identity::KEYS,
            Self::Totp => Totp::KEYS,
            Self::SshKey => SshKey::KEYS,
            Self::AgeKey => AgeKey::KEYS,
            Self::OpenbaoCredential => OpenbaoCredential::KEYS,
            Self::BankAccount => BankAccount::KEYS,
            Self::SoftwareLicense => SoftwareLicense::KEYS,
            Self::CryptoWallet => CryptoWallet::KEYS,
            Self::Wifi => Wifi::KEYS,
            Self::IdDocument => IdDocument::KEYS,
            Self::ApiCredential => ApiCredential::KEYS,
        }
    }

    #[must_use]
    pub fn field_key(self, key: &str) -> Option<FieldKey> {
        self.field_keys().iter().copied().find(|k| k.key == key)
    }
}

impl ItemKind {
    /// Every field with its stored value, in [`ItemType::field_keys`] order.
    #[must_use]
    pub fn fields(&self) -> Vec<(FieldKey, FieldRef<'_>)> {
        self.item_type()
            .field_keys()
            .iter()
            .filter_map(|k| Some((*k, self.field(k.key)?)))
            .collect()
    }

    /// `None` if `key` is not a field of this type.
    #[must_use]
    pub fn field(&self, key: &str) -> Option<FieldRef<'_>> {
        match self {
            Self::Login(v) => v.get(key),
            Self::Note(_) => None,
            Self::Card(v) => v.get(key),
            Self::Identity(v) => v.get(key),
            Self::Totp(v) => v.get(key),
            Self::SshKey(v) => v.get(key),
            Self::AgeKey(v) => v.get(key),
            Self::OpenbaoCredential(v) => v.get(key),
            Self::BankAccount(v) => v.get(key),
            Self::SoftwareLicense(v) => v.get(key),
            Self::CryptoWallet(v) => v.get(key),
            Self::Wifi(v) => v.get(key),
            Self::IdDocument(v) => v.get(key),
            Self::ApiCredential(v) => v.get(key),
        }
    }

    /// Setting an identity's address field creates the address.
    ///
    /// # Errors
    /// [`Error::UnknownField`] if `key` is not a field of this type; [`Error::FieldType`] if
    /// `value` is another kind than the field.
    pub fn set_field(&mut self, key: &str, value: FieldInput) -> Result<()> {
        let field = self
            .item_type()
            .field_key(key)
            .ok_or_else(|| Error::UnknownField {
                key: key.to_owned(),
            })?;
        if matches!(self, Self::Wifi(_))
            && key == "hidden"
            && let FieldInput::Text(Some(v)) = &value
            && v.parse::<bool>().is_err()
        {
            return Err(Error::FieldType { key: field.key });
        }
        if field.kind != value.kind() {
            return Err(Error::FieldType { key: field.key });
        }
        match self {
            Self::Login(v) => v.set(key, value),
            Self::Note(_) => {}
            Self::Card(v) => v.set(key, value),
            Self::Identity(v) => v.set(key, value),
            Self::Totp(v) => v.set(key, value),
            Self::SshKey(v) => v.set(key, value),
            Self::AgeKey(v) => v.set(key, value),
            Self::OpenbaoCredential(v) => v.set(key, value),
            Self::BankAccount(v) => v.set(key, value),
            Self::SoftwareLicense(v) => v.set(key, value),
            Self::CryptoWallet(v) => v.set(key, value),
            Self::Wifi(v) => v.set(key, value),
            Self::IdDocument(v) => v.set(key, value),
            Self::ApiCredential(v) => v.set(key, value),
        }
        Ok(())
    }
}

/// Struct field type that reads and writes as one [`FieldKind`].
trait Slot {
    const KIND: FieldKind;
    const REQUIRED: bool;
    fn get(&self) -> FieldRef<'_>;
    /// Ignores a value of another kind (checked by the caller).
    fn set(&mut self, value: FieldInput);
}

macro_rules! slot {
    ($ty:ty, $kind:ident, $required:literal, |$v:ident| $get:expr, $set:expr) => {
        impl Slot for $ty {
            const KIND: FieldKind = FieldKind::$kind;
            const REQUIRED: bool = $required;
            fn get(&self) -> FieldRef<'_> {
                let $v = self;
                FieldRef::$kind($get)
            }
            fn set(&mut self, value: FieldInput) {
                if let FieldInput::$kind(new) = value {
                    *self = $set(new);
                }
            }
        }
    };
}

slot!(
    Option<bool>,
    Text,
    false,
    |v| v.map(|hidden| if hidden { "true" } else { "false" }),
    |v: Option<String>| v.and_then(|s| s.parse().ok())
);
slot!(Option<String>, Text, false, |v| v.as_deref(), identity);
slot!(
    String,
    Text,
    true,
    |v| Some(v.as_str()),
    Option::unwrap_or_default
);
slot!(Option<SecretText>, Secret, false, |v| v.as_ref(), identity);
slot!(SecretText, Secret, true, |v| Some(v), or_empty);
slot!(Vec<String>, List, true, |v| v, identity);
slot!(Vec<UrlMatch>, Urls, true, |v| v, identity);

fn or_empty(secret: Option<SecretText>) -> SecretText {
    secret.unwrap_or_else(|| SecretText::from(String::new()))
}

/// Key entry typed by the field `get` reads; `get` is never called.
const fn key_of<S, T: Slot>(_get: fn(&S) -> &T, key: &'static str) -> FieldKey {
    FieldKey {
        key,
        kind: T::KIND,
        required: T::REQUIRED,
    }
}

fn nested_get<'a, N, T: Slot + 'a>(nested: Option<&'a N>, get: fn(&N) -> &T) -> FieldRef<'a> {
    nested.map_or(FieldRef::unset(T::KIND), |n| get(n).get())
}

/// Field table of one kind struct: key list, read and write by key. `; via: Type { .. }` flattens
/// the fields of an optional nested struct.
trait Table {
    const KEYS: &'static [FieldKey];
    fn get(&self, key: &str) -> Option<FieldRef<'_>>;
    /// Ignores an unknown key (checked by the caller).
    fn set(&mut self, key: &str, value: FieldInput);
}

macro_rules! table {
    ($ty:ty { $($field:ident),* $(,)? $(; $via:ident: $nested:ty { $($sub:ident),* $(,)? })? }) => {
        impl Table for $ty {
            const KEYS: &'static [FieldKey] = &[
                $(key_of(|s: &$ty| &s.$field, stringify!($field)),)*
                $($(key_of(|n: &$nested| &n.$sub, stringify!($sub)),)*)?
            ];

            fn get(&self, key: &str) -> Option<FieldRef<'_>> {
                Some(match key {
                    $(stringify!($field) => Slot::get(&self.$field),)*
                    $($(stringify!($sub) => {
                        nested_get(self.$via.as_ref(), |n: &$nested| &n.$sub)
                    })*)?
                    _ => return None,
                })
            }

            fn set(&mut self, key: &str, value: FieldInput) {
                match key {
                    $(stringify!($field) => Slot::set(&mut self.$field, value),)*
                    $($(stringify!($sub) => {
                        Slot::set(&mut self.$via.get_or_insert_with(Default::default).$sub, value);
                    })*)?
                    _ => {}
                }
            }
        }
    };
}

table!(Login {
    username,
    password,
    urls,
    totp
});
table!(Card {
    holder,
    number,
    brand,
    expiry,
    cvv,
    pin
});
table!(Identity {
    first_name,
    middle_name,
    last_name,
    email,
    phone,
    company,
    birth_date;
    address: crate::Address {
        street,
        city,
        region,
        postal_code,
        country
    }
});
table!(Totp {
    uri,
    issuer,
    account
});
table!(SshKey {
    private_key,
    public_key,
    fingerprint,
    algorithm,
    passphrase,
    hosts
});
table!(AgeKey {
    identity,
    recipient
});
table!(BankAccount {
    holder,
    iban,
    account,
    bic,
    routing,
    pin
});
table!(SoftwareLicense {
    product,
    key,
    licensee,
    version,
    purchased
});
table!(CryptoWallet {
    seed_phrase,
    address,
    password
});
table!(ApiCredential {
    key,
    secret,
    host,
    expires
});
table!(Wifi {
    ssid,
    password,
    security,
    hidden
});
table!(IdDocument {
    kind,
    number,
    issuer,
    issued,
    expires
});
table!(OpenbaoCredential {
    address,
    namespace,
    token,
    role_id,
    secret_id,
    unseal_share,
    recovery_share
});

#[cfg(test)]
mod tests {
    use super::*;
    use crate::UrlRule;

    fn sample_value(key: FieldKey) -> &'static str {
        if key.key == "hidden" { "true" } else { key.key }
    }

    fn sample(key: FieldKey) -> FieldInput {
        match key.kind {
            FieldKind::Text => FieldInput::Text(Some(sample_value(key).to_owned())),
            FieldKind::List => FieldInput::List(vec![key.key.to_owned()]),
            FieldKind::Urls => FieldInput::Urls(vec![UrlMatch {
                url: key.key.to_owned(),
                rule: UrlRule::Exact,
            }]),
            FieldKind::Secret => FieldInput::Secret(Some(SecretText::from(key.key.to_owned()))),
        }
    }

    fn text(value: FieldRef<'_>) -> Option<String> {
        match value {
            FieldRef::Text(v) => v.map(str::to_owned),
            FieldRef::Secret(v) => v.map(|s| s.expose().to_owned()),
            FieldRef::List(l) => l.first().cloned(),
            FieldRef::Urls(u) => u.first().map(|u| u.url.clone()),
        }
    }

    #[test]
    fn every_key_reads_back_what_was_set() -> Result<()> {
        for item_type in ItemType::ALL {
            let mut kind = ItemKind::blank(item_type);
            for key in item_type.field_keys() {
                kind.set_field(key.key, sample(*key))?;
            }
            let fields = kind.fields();
            let keys: Vec<FieldKey> = fields.iter().map(|(k, _)| *k).collect();
            assert_eq!(keys, item_type.field_keys(), "{item_type:?}");
            for (key, value) in fields {
                assert_eq!(
                    text(value).as_deref(),
                    Some(sample_value(key)),
                    "{item_type:?}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn cleared_fields_read_as_unset_or_empty() -> Result<()> {
        let mut kind = ItemKind::blank(ItemType::SshKey);
        kind.set_field("private_key", FieldInput::Secret(None))?;
        kind.set_field("passphrase", FieldInput::Secret(None))?;
        assert!(matches!(
            kind.field("private_key"),
            Some(FieldRef::Secret(Some(s))) if s.expose().is_empty()
        ));
        assert!(matches!(
            kind.field("passphrase"),
            Some(FieldRef::Secret(None))
        ));
        assert!(SshKey::KEYS[0].required && !SshKey::KEYS[4].required);
        Ok(())
    }

    #[test]
    fn identity_address_is_created_on_set_and_unset_without_one() -> Result<()> {
        let mut kind = ItemKind::blank(ItemType::Identity);
        assert!(matches!(kind.field("city"), Some(FieldRef::Text(None))));
        kind.set_field("city", FieldInput::Text(Some("Town".into())))?;
        let ItemKind::Identity(identity) = &kind else {
            unreachable!("blank keeps the type");
        };
        assert_eq!(
            identity.address.as_ref().and_then(|a| a.city.as_deref()),
            Some("Town")
        );
        Ok(())
    }

    #[test]
    fn unknown_keys_and_wrong_value_kinds_are_rejected() {
        let mut kind = ItemKind::blank(ItemType::Card);
        assert!(matches!(
            kind.set_field("title", FieldInput::Text(None)),
            Err(Error::UnknownField { .. })
        ));
        assert!(matches!(
            kind.set_field("number", FieldInput::Text(None)),
            Err(Error::FieldType { key: "number" })
        ));
        assert!(kind.field("title").is_none());
        assert!(ItemKind::blank(ItemType::Note).fields().is_empty());
    }
}
