//! IPC shapes for items. Index-tier summaries and masked details go out; secret
//! values leave only through `item_reveal` / clipboard.

mod fields;
mod hotp;
mod input;

use std::collections::BTreeMap;

use base64ct::{Base64UrlUnpadded, Encoding as _};
use rs_pass_model::CustomField as ModelCustom;
use rs_pass_model::{CustomKind, IndexTier, Item, ItemId, ItemKind, ItemType, Timestamp, VaultId};
use serde::{Deserialize, Serialize};
use specta::Type;
use zeroize::Zeroizing;

use crate::error::{CommandResult, ErrorCode};

pub use hotp::CustomHotpSource;
pub(crate) use hotp::custom_source as custom_hotp_source;
pub use input::to_item;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Login,
    Note,
    Card,
    Identity,
    Totp,
    SshKey,
    AgeKey,
    OpenbaoCredential,
    BankAccount,
    SoftwareLicense,
    CryptoWallet,
    ApiCredential,
    Wifi,
    IdDocument,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum CustomFieldKind {
    Text,
    Hidden,
    Url,
    Email,
    Phone,
    Date,
    Totp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(untagged)]
pub enum FieldValue {
    Text(String),
    List(Vec<String>),
}

#[derive(Debug, Default, Deserialize, Type)]
pub struct ItemFilter {
    #[serde(default)]
    #[specta(optional)]
    pub trashed: Option<bool>,
    #[serde(default)]
    #[specta(optional)]
    pub favorite: Option<bool>,
    #[serde(default)]
    #[specta(optional)]
    pub kind: Option<Kind>,
    #[serde(default)]
    #[specta(optional)]
    pub tag: Option<String>,
    /// Only this vault; all vaults of the account when absent.
    #[serde(default)]
    #[specta(optional)]
    pub vault: Option<String>,
    /// Active and trashed items in one answer (`ItemSummary::trashed` tells them apart);
    /// `trashed` is then ignored.
    #[serde(default)]
    #[specta(optional)]
    pub with_trash: Option<bool>,
}

impl ItemFilter {
    pub fn scope(&self) -> rs_pass_vault::Scope {
        if self.with_trash == Some(true) {
            rs_pass_vault::Scope::All
        } else if self.trashed == Some(true) {
            rs_pass_vault::Scope::Trash
        } else {
            rs_pass_vault::Scope::Active
        }
    }
}

/// Index tier only. `has_passkey` is absent when `false` (hand-written `Serialize` below).
#[derive(Debug, Clone, Type)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent row flags the UI filters on"
)]
pub struct ItemSummary {
    pub id: String,
    pub vault_id: String,
    pub kind: Kind,
    pub title: String,
    pub subtitle: Option<String>,
    /// Has a URL (a login: "Open website"). URLs themselves stay out of the list: search runs in
    /// Rust (`item_search`).
    pub has_url: bool,
    /// A login with at least one passkey (sidebar "Passkeys").
    #[specta(optional)]
    pub has_passkey: bool,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub trashed: bool,
    /// Unix ms. Set by `item_list` only (secret tier, decrypted for sorting); `null` elsewhere.
    #[specta(type = Option<f64>)]
    pub created: Option<i64>,
    #[specta(type = Option<f64>)]
    pub modified: Option<i64>,
    /// Unix ms of the last copy, reveal or fill on this device (`item_list` only).
    #[specta(type = Option<f64>)]
    pub last_used: Option<i64>,
}

/// Rows without passkeys (most) carry no `has_passkey` key: list size (PERF-14).
/// `serde(skip_serializing_if)` would split the exported type into serialize and deserialize
/// variants, and every type holding it.
impl Serialize for ItemSummary {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct as _;
        let Self {
            id,
            vault_id,
            kind,
            title,
            subtitle,
            has_url,
            has_passkey,
            tags,
            favorite,
            trashed,
            created,
            modified,
            last_used,
        } = self;
        let mut row = s.serialize_struct("ItemSummary", 12 + usize::from(*has_passkey))?;
        row.serialize_field("id", id)?;
        row.serialize_field("vault_id", vault_id)?;
        row.serialize_field("kind", kind)?;
        row.serialize_field("title", title)?;
        row.serialize_field("subtitle", subtitle)?;
        row.serialize_field("has_url", has_url)?;
        if *has_passkey {
            row.serialize_field("has_passkey", has_passkey)?;
        } else {
            row.skip_field("has_passkey")?;
        }
        row.serialize_field("tags", tags)?;
        row.serialize_field("favorite", favorite)?;
        row.serialize_field("trashed", trashed)?;
        row.serialize_field("created", created)?;
        row.serialize_field("modified", modified)?;
        row.serialize_field("last_used", last_used)?;
        row.end()
    }
}

#[derive(Debug, Serialize, Type)]
pub struct CustomField {
    /// Opaque; stable across edits.
    pub id: String,
    pub label: String,
    pub kind: CustomFieldKind,
    pub section: Option<String>,
    /// `null` for secret kinds (`hidden`, `totp`): masked, use `item_reveal`.
    pub value: Option<String>,
    /// Unambiguous HOTP source; no seed, counter or generated code.
    #[specta(optional)]
    pub hotp: Option<CustomHotpSource>,
}

#[derive(Debug, Serialize, Type)]
pub struct ItemDetail {
    /// Exact revision to confirm when saving the complete form.
    pub revision: String,
    pub id: String,
    pub vault_id: String,
    pub kind: Kind,
    pub title: String,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub notes: String,
    pub fields: BTreeMap<String, FieldValue>,
    /// Keys of secret fields that hold a value. Values never sent here.
    pub secrets: Vec<String>,
    /// Valid built-in HOTP: details require an explicit consuming copy, never time-code polling.
    #[specta(optional)]
    pub hotp: bool,
    pub custom: Vec<CustomField>,
    /// Filenames and byte counts only. File content stays in Rust.
    #[specta(optional)]
    pub attachments: BTreeMap<String, u32>,
    /// Login passkeys, read-only; private keys never leave the core.
    pub passkeys: Vec<PasskeySummary>,
    /// Logins: never shown in suggestions while locked (mobile autofill).
    pub hide_while_locked: bool,
    pub created: String,
    pub modified: String,
    pub trashed_at: Option<String>,
}

/// A login's passkey as the item view shows it; never key material.
#[derive(Debug, Serialize, Type)]
pub struct PasskeySummary {
    /// Unpadded base64url, as the extension bridge sends it; `item_passkey_delete` takes it.
    pub credential_id: String,
    pub rp_id: String,
    pub user_name: String,
    pub user_display_name: Option<String>,
    pub created: String,
    /// The site may offer it without asking for the username first (resident key).
    pub discoverable: bool,
}

/// Secret typed by the user; zeroized after use.
#[derive(Deserialize, Type)]
#[serde(transparent)]
pub struct SecretInput(#[specta(type = String)] Zeroizing<String>);

impl std::fmt::Debug for SecretInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretInput([REDACTED])")
    }
}

#[derive(Debug, Deserialize, Type)]
pub struct CustomFieldInput {
    #[serde(default)]
    #[specta(optional)]
    pub id: Option<String>,
    pub label: String,
    pub kind: CustomFieldKind,
    pub section: Option<String>,
    /// Absent on update of a secret kind = keep stored value.
    #[serde(default)]
    #[specta(optional)]
    pub value: Option<SecretInput>,
}

#[derive(Debug, Deserialize, Type)]
pub struct ItemInput {
    pub kind: Kind,
    pub title: String,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub notes: String,
    pub fields: BTreeMap<String, FieldValue>,
    /// Only listed keys are written; absent key = keep stored value, `""` = clear.
    pub secrets: BTreeMap<String, SecretInput>,
    pub custom: Vec<CustomFieldInput>,
    /// Logins: keep out of suggestions while locked (synced). Absent = keep the stored value.
    #[serde(default)]
    #[specta(optional)]
    pub hide_while_locked: Option<bool>,
}

/// Field ref for copying the current one-time code instead of the seed.
pub const TOTP_CODE_FIELD: &str = "totp_code";
/// Field ref for copying a login username (not a secret: outside the secret-access limits).
pub const USERNAME_FIELD: &str = "username";
const CUSTOM_PREFIX: &str = "custom:";

pub fn parse_id(id: &str) -> CommandResult<ItemId> {
    id.parse().map_err(|_| ErrorCode::InvalidInput.into())
}

pub fn parse_vault_id(id: &str) -> CommandResult<VaultId> {
    id.parse().map_err(|_| ErrorCode::InvalidInput.into())
}

pub fn iso(ts: Timestamp) -> String {
    jiff::Timestamp::from_millisecond(ts.0).map_or_else(|_| String::new(), |t| t.to_string())
}

#[cfg(test)]
thread_local! {
    pub(crate) static TEST_NOW: std::cell::Cell<Option<i64>> = const { std::cell::Cell::new(None) };
}

pub fn now() -> Timestamp {
    #[cfg(test)]
    if let Some(ms) = TEST_NOW.get() {
        return Timestamp(ms);
    }
    Timestamp(jiff::Timestamp::now().as_millisecond())
}

/// `vault`: the vault id as text (formatted once per list, not per row).
pub fn summary(tier: &IndexTier, vault: &str) -> ItemSummary {
    let subtitle = match tier.item_type {
        ItemType::Login => tier
            .username
            .clone()
            .or_else(|| tier.passkeys.first().map(|p| p.user_name.clone())),
        ItemType::Card => {
            let last4 = tier.card_last4.as_ref().map(|d| format!("•••• {d}"));
            let parts: Vec<String> = [tier.card_brand.clone(), last4]
                .into_iter()
                .flatten()
                .collect();
            Some(parts.join(" ")).filter(|s| !s.is_empty())
        }
        ItemType::SshKey => tier.ssh_fingerprint.clone(),
        ItemType::AgeKey => tier.age_recipient.clone(),
        ItemType::OpenbaoCredential => tier.openbao_address.clone(),
        ItemType::BankAccount
        | ItemType::SoftwareLicense
        | ItemType::CryptoWallet
        | ItemType::Wifi
        | ItemType::IdDocument
        | ItemType::ApiCredential
        | ItemType::Note
        | ItemType::Identity
        | ItemType::Totp => None,
    };
    ItemSummary {
        id: tier.id.to_string(),
        vault_id: vault.to_owned(),
        kind: tier.item_type.into(),
        title: tier.title.clone(),
        subtitle,
        has_url: !tier.urls.is_empty(),
        has_passkey: !tier.passkeys.is_empty(),
        tags: tier.tags.clone(),
        favorite: tier.favorite,
        trashed: tier.deleted_at.is_some(),
        created: None,
        modified: None,
        last_used: None,
    }
}

/// Wire name of the item type (`login`, `ssh_key`, ...).
pub fn kind_name(kind: ItemType) -> String {
    serde_json::to_value(Kind::from(kind))
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// `filter` beyond trash and vault (the caller's scope), on the index tier before any summary.
pub fn matches(tier: &IndexTier, filter: &ItemFilter) -> bool {
    filter.favorite.is_none_or(|f| !f || tier.favorite)
        && filter.kind.is_none_or(|k| k == Kind::from(tier.item_type))
        && filter.tag.as_ref().is_none_or(|t| tier.tags.contains(t))
}

pub(crate) fn notes(item: &Item) -> &str {
    fields::note_body(&item.kind)
        .or(item.notes.as_ref())
        .map_or("", |n| n.expose())
}

pub fn detail(item: &Item, revision: String) -> ItemDetail {
    let (fields, secrets) = fields::read(&item.kind);
    ItemDetail {
        revision,
        id: item.id.to_string(),
        vault_id: item.vault_id.to_string(),
        kind: item.kind.item_type().into(),
        title: item.title.clone(),
        tags: item.tags.clone(),
        favorite: item.favorite,
        notes: notes(item).to_owned(),
        fields,
        secrets,
        hotp: fields::totp_uri(&item.kind)
            .is_some_and(|uri| rs_pass_otp::is_hotp(uri).unwrap_or(false)),
        custom: item
            .custom
            .iter()
            .enumerate()
            .map(|(i, c)| CustomField {
                id: custom_id(c, i),
                label: c.label.clone(),
                kind: c.kind.into(),
                section: c.section.clone(),
                value: (!is_secret_custom(c.kind)).then(|| c.value.expose().to_owned()),
                hotp: hotp::custom_source(item, c),
            })
            .collect(),
        hide_while_locked: matches!(&item.kind, ItemKind::Login(l) if l.hide_while_locked),
        attachments: item
            .attachments
            .iter()
            .map(|(name, data)| {
                (
                    name.to_owned(),
                    u32::try_from(data.expose().len()).unwrap_or(u32::MAX),
                )
            })
            .collect(),
        passkeys: match &item.kind {
            ItemKind::Login(l) => l
                .passkeys
                .iter()
                .map(|p| PasskeySummary {
                    credential_id: Base64UrlUnpadded::encode_string(&p.credential_id),
                    rp_id: p.rp_id.clone(),
                    user_name: p.user_name.clone(),
                    user_display_name: p.user_display_name.clone(),
                    created: iso(p.created),
                    discoverable: p.discoverable,
                })
                .collect(),
            _ => Vec::new(),
        },
        created: iso(item.created),
        modified: iso(item.modified),
        trashed_at: item.deleted_at.map(iso),
    }
}

/// Plaintext of a secret field (`password`, `custom:<id>`, ...) for reveal or copy.
pub fn secret_value(item: &Item, field: &str) -> CommandResult<Zeroizing<String>> {
    let text = match field.strip_prefix(CUSTOM_PREFIX) {
        Some(id) => find_custom(item, id).map(|c| &c.value),
        None => fields::secret(&item.kind, field),
    };
    text.map(|t| Zeroizing::new(t.expose().to_owned()))
        .ok_or_else(|| ErrorCode::NotFound.into())
}

/// Keys of the item's secret fields that hold a value (`ItemDetail::secrets`).
pub fn secret_keys(item: &Item) -> Vec<String> {
    fields::read(&item.kind).1
}

/// `otpauth://` source of the item's one-time code.
pub fn totp_source(item: &Item) -> CommandResult<&rs_pass_model::SecretText> {
    fields::totp_uri(&item.kind).ok_or_else(|| ErrorCode::NotFound.into())
}

/// Stored id; position for records written before custom field ids existed.
fn custom_id(field: &ModelCustom, index: usize) -> String {
    field
        .id
        .map_or_else(|| index.to_string(), |id| id.to_string())
}

fn find_custom<'a>(item: &'a Item, id: &str) -> Option<&'a ModelCustom> {
    item.custom
        .iter()
        .enumerate()
        .find_map(|(i, c)| (custom_id(c, i) == id).then_some(c))
}

const fn is_secret_custom(kind: CustomKind) -> bool {
    matches!(kind, CustomKind::Hidden | CustomKind::Totp)
}

impl From<ItemType> for Kind {
    fn from(t: ItemType) -> Self {
        match t {
            ItemType::Login => Self::Login,
            ItemType::Note => Self::Note,
            ItemType::Card => Self::Card,
            ItemType::Identity => Self::Identity,
            ItemType::Totp => Self::Totp,
            ItemType::SshKey => Self::SshKey,
            ItemType::AgeKey => Self::AgeKey,
            ItemType::OpenbaoCredential => Self::OpenbaoCredential,
            ItemType::BankAccount => Self::BankAccount,
            ItemType::SoftwareLicense => Self::SoftwareLicense,
            ItemType::CryptoWallet => Self::CryptoWallet,
            ItemType::Wifi => Self::Wifi,
            ItemType::IdDocument => Self::IdDocument,
            ItemType::ApiCredential => Self::ApiCredential,
        }
    }
}

impl From<Kind> for ItemType {
    fn from(k: Kind) -> Self {
        match k {
            Kind::Login => Self::Login,
            Kind::Note => Self::Note,
            Kind::Card => Self::Card,
            Kind::Identity => Self::Identity,
            Kind::Totp => Self::Totp,
            Kind::SshKey => Self::SshKey,
            Kind::AgeKey => Self::AgeKey,
            Kind::OpenbaoCredential => Self::OpenbaoCredential,
            Kind::BankAccount => Self::BankAccount,
            Kind::SoftwareLicense => Self::SoftwareLicense,
            Kind::CryptoWallet => Self::CryptoWallet,
            Kind::Wifi => Self::Wifi,
            Kind::IdDocument => Self::IdDocument,
            Kind::ApiCredential => Self::ApiCredential,
        }
    }
}

impl From<CustomKind> for CustomFieldKind {
    fn from(k: CustomKind) -> Self {
        match k {
            CustomKind::Text => Self::Text,
            CustomKind::Hidden => Self::Hidden,
            CustomKind::Url => Self::Url,
            CustomKind::Email => Self::Email,
            CustomKind::Phone => Self::Phone,
            CustomKind::Date => Self::Date,
            CustomKind::Totp => Self::Totp,
        }
    }
}

impl From<CustomFieldKind> for CustomKind {
    fn from(k: CustomFieldKind) -> Self {
        match k {
            CustomFieldKind::Text => Self::Text,
            CustomFieldKind::Hidden => Self::Hidden,
            CustomFieldKind::Url => Self::Url,
            CustomFieldKind::Email => Self::Email,
            CustomFieldKind::Phone => Self::Phone,
            CustomFieldKind::Date => Self::Date,
            CustomFieldKind::Totp => Self::Totp,
        }
    }
}

#[cfg(test)]
mod tests {
    use rs_pass_model::{IndexTier, ItemId, ItemType, UrlMatch, UrlRule};

    /// Field keys per kind in `kinds.ts`, with secrecy (`secret(...)` entries).
    fn ui_field_keys(kinds: &str) -> Vec<(&str, Vec<(&str, bool)>)> {
        let table = kinds
            .split_once("export const KINDS")
            .map_or("", |(_, t)| t);
        let mut out: Vec<(&str, Vec<(&str, bool)>)> = Vec::new();
        for line in table.lines() {
            let kind = line
                .strip_prefix("  ")
                .and_then(|l| l.split_once(": {"))
                .map(|(name, _)| name)
                .filter(|n| n.chars().all(|c| c.is_ascii_lowercase() || c == '_'));
            if let Some(kind) = kind {
                out.push((kind, Vec::new()));
            }
            let Some((_, keys)) = out.last_mut() else {
                continue;
            };
            for (marker, secret) in [("key: \"", false), ("secret(\"", true)] {
                let found = line.split(marker).skip(1);
                keys.extend(found.filter_map(|k| Some((k.split_once('"')?.0, secret))));
            }
        }
        out
    }

    /// `kinds.ts` labels the model's field keys (`rs_pass_model::ItemType::field_keys`).
    #[test]
    fn ui_kinds_list_the_model_field_keys() {
        let kinds = include_str!("../../../../ui/src/features/items/types/kinds.ts");
        let ui = ui_field_keys(kinds);
        assert_eq!(ui.len(), rs_pass_model::ItemType::ALL.len(), "{ui:?}");
        for (name, mut keys) in ui {
            let kind: super::Kind =
                serde_json::from_value(serde_json::Value::from(name)).expect("kind name");
            let mut model: Vec<(&str, bool)> = rs_pass_model::ItemType::from(kind)
                .field_keys()
                .iter()
                .map(|k| (k.key, k.secret()))
                .collect();
            keys.sort_unstable();
            model.sort_unstable();
            assert_eq!(keys, model, "{name}: kinds.ts and the model disagree");
        }
    }

    /// Rows without passkeys carry no `has_passkey` key (list size, PERF-14).
    #[test]
    fn summary_marks_logins_with_passkeys() {
        let mut tier = IndexTier {
            id: ItemId::new_random(),
            item_type: ItemType::Login,
            title: "example.com".into(),
            favorite: false,
            tags: Vec::new(),
            urls: Vec::new(),
            username: None,
            card_brand: None,
            card_last4: None,
            ssh_public_key: None,
            ssh_fingerprint: None,
            ssh_hosts: Vec::new(),
            age_recipient: None,
            openbao_address: None,
            openbao_namespace: None,
            deleted_at: None,
            passkeys: Vec::new(),
        };
        let json = |t: &IndexTier| serde_json::to_value(super::summary(t, "v")).expect("json");
        assert_eq!(json(&tier).get("has_passkey"), None);
        tier.passkeys.push(rs_pass_model::PasskeyIndex {
            rp_id: "example.com".into(),
            user_name: "ann".into(),
            user_display_name: None,
            credential_id: vec![1; 16],
        });
        assert_eq!(json(&tier)["has_passkey"], true);
        assert_eq!(json(&tier)["subtitle"], "ann");
    }

    /// PERF-14: `item_list` of 10 000 logins (as `crates/bench`): 3.19 MB of JSON without URLs
    /// (≈ 3.6 MB with them). The 1.5 MB target needs a compact wire format, not fewer fields.
    #[test]
    fn ten_thousand_summaries_stay_under_3_3_megabytes() {
        let vault = ItemId::new_random().to_string();
        let summaries: Vec<_> = (0..10_000)
            .map(|i| {
                let tier = IndexTier {
                    id: ItemId::new_random(),
                    item_type: ItemType::Login,
                    title: format!("Account {i} at site{i}.example"),
                    favorite: i % 50 == 0,
                    tags: vec![format!("tag{}", i % 20)],
                    urls: vec![UrlMatch {
                        url: format!("https://site{i}.example/login"),
                        rule: UrlRule::default(),
                    }],
                    username: Some(format!("user{i}@mail.example")),
                    card_brand: None,
                    card_last4: None,
                    ssh_public_key: None,
                    ssh_fingerprint: None,
                    ssh_hosts: Vec::new(),
                    age_recipient: None,
                    openbao_address: None,
                    openbao_namespace: None,
                    deleted_at: None,
                    passkeys: Vec::new(),
                };
                let mut summary = super::summary(&tier, &vault);
                summary.created = Some(1_761_000_000_000);
                summary.modified = Some(1_761_000_000_000);
                summary
            })
            .collect();
        let bytes = serde_json::to_vec(&summaries).expect("json").len();
        eprintln!("item_list JSON, 10 000 logins: {bytes} bytes");
        assert!(bytes < 3_300_000, "{bytes} bytes");
    }
}
