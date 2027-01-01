use rs_pass_model::{FieldRef, Item, ItemType};
use rs_pass_sync_proto::Entry;
use serde::Serialize;
use wasm_bindgen::prelude::*;

use crate::{WebVault, invalid};

pub(crate) type Fields<'a> = Vec<(String, &'a str)>;

#[derive(Serialize)]
struct Summary<'a> {
    id: String,
    title: &'a str,
    kind: &'static str,
    tags: &'a [String],
}

#[derive(Serialize)]
struct Details<'a> {
    title: &'a str,
    fields: Vec<(String, String)>,
    has_secrets: bool,
    attachments: Vec<&'a str>,
}

#[wasm_bindgen]
impl WebVault {
    /// Render item summaries after every captured log head has been verified.
    ///
    /// # Errors
    /// The download is incomplete or summaries could not be encoded.
    pub fn items(&self) -> Result<String, JsError> {
        if !self.download.complete() {
            return Err(invalid());
        }
        let mut items = self
            .items
            .values()
            .filter_map(visible)
            .map(|item| Summary {
                id: item.id.to_string(),
                title: &item.title,
                kind: kind(item.kind.item_type()),
                tags: &item.tags,
            })
            .collect::<Vec<_>>();
        items.sort_by(|a, b| a.title.cmp(b.title).then_with(|| a.id.cmp(&b.id)));
        serde_json::to_string(&items).map_err(|_| invalid())
    }

    /// Render public fields and list the available local attachment downloads.
    ///
    /// # Errors
    /// This item is unavailable.
    pub fn details(&self, id: &str) -> Result<String, JsError> {
        let item = self.visible_item(id)?;
        let mut fields = Vec::new();
        for (key, value) in item.kind.fields() {
            let value = match value {
                FieldRef::Text(Some(value)) => value.to_owned(),
                FieldRef::List(values) => values.join("\n"),
                FieldRef::Urls(urls) => urls
                    .iter()
                    .map(|url| url.url.as_str())
                    .collect::<Vec<_>>()
                    .join("\n"),
                FieldRef::Text(None) | FieldRef::Secret(_) => continue,
            };
            if !value.is_empty() {
                fields.push((label(key.key), value));
            }
        }
        if !item.tags.is_empty() {
            fields.push(("Tags".to_owned(), item.tags.join(", ")));
        }
        let details = Details {
            title: &item.title,
            fields,
            has_secrets: !secret_fields(item).is_empty(),
            attachments: item.attachments.iter().map(|(name, _)| name).collect(),
        };
        serde_json::to_string(&details).map_err(|_| invalid())
    }

    /// Render the selected item's secrets after an explicit request.
    ///
    /// # Errors
    /// This item is unavailable.
    pub fn secrets(&self, id: &str) -> Result<JsValue, JsError> {
        let encoded =
            serde_json::to_string(&secret_fields(self.visible_item(id)?)).map_err(|_| invalid())?;
        let encoded = zeroize::Zeroizing::new(encoded);
        Ok(JsValue::from_str(&encoded))
    }

    /// Read one attachment on this device.
    ///
    /// # Errors
    /// This item or attachment is unavailable.
    pub fn attachment(&self, id: &str, name: &str) -> Result<Vec<u8>, JsError> {
        let bytes = self
            .visible_item(id)?
            .attachments
            .get(name)
            .ok_or_else(invalid)?;
        Ok(bytes.expose().to_vec())
    }
}

impl WebVault {
    fn visible_item(&self, id: &str) -> Result<&Item, JsError> {
        if !self.download.complete() {
            return Err(invalid());
        }
        self.items
            .get(&id.parse().map_err(|_| invalid())?)
            .and_then(visible)
            .ok_or_else(invalid)
    }
}

fn visible(entry: &Entry) -> Option<&Item> {
    match entry {
        Entry::Live(state) if state.item.deleted_at.is_none() => Some(&state.item),
        _ => None,
    }
}

pub(crate) fn secret_fields(item: &Item) -> Fields<'_> {
    let mut fields = item
        .kind
        .fields()
        .into_iter()
        .filter_map(|(key, value)| match value {
            FieldRef::Secret(Some(secret)) if !secret.expose().is_empty() => {
                Some((label(key.key), secret.expose()))
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    if let Some(notes) = &item.notes
        && !notes.expose().is_empty()
    {
        fields.push(("Notes".to_owned(), notes.expose()));
    }
    fields.extend(
        item.custom
            .iter()
            .map(|field| (field.label.clone(), field.value.expose())),
    );
    fields
}

fn label(key: &str) -> String {
    let mut chars = key.chars();
    let prefix = chars.next().into_iter().flat_map(char::to_uppercase);
    prefix
        .chain(chars.map(|c| if c == '_' { ' ' } else { c }))
        .collect()
}

fn kind(kind: ItemType) -> &'static str {
    match kind {
        ItemType::Login => "Login",
        ItemType::Note => "Secure note",
        ItemType::Card => "Card",
        ItemType::Identity => "Identity",
        ItemType::Totp => "One-time password",
        ItemType::SshKey => "SSH key",
        ItemType::AgeKey => "age key",
        ItemType::OpenbaoCredential => "OpenBao credential",
        ItemType::BankAccount => "Bank account",
        ItemType::SoftwareLicense => "Software license",
        ItemType::CryptoWallet => "Crypto wallet",
        ItemType::ApiCredential => "API credential",
        ItemType::Wifi => "Wi-Fi",
        ItemType::IdDocument => "ID document",
    }
}
