//! FIDO Credential Exchange Format (CXF 1.0) JSON, types from `credential-exchange-format`.
//! Mapping: `docs/product/import-export.md` § CXF.

mod api;
mod card;
mod document;
mod export;
mod fields;
mod identity;
pub(crate) mod key;
mod login;
mod otp;
mod read;
mod wifi;

use std::collections::{HashMap, HashSet};

use credential_exchange_format::{B64Url, Collection, EditableFieldValue, Header};
use rs_pass_model::Timestamp;
use serde::Deserialize as _;
use serde_json::Value;

use crate::bitwarden::json_error;
use crate::draft::{Warnings, from_unix_secs, text_opt};
use crate::{Error, Format, ImportOptions, Imported, Result, WarningKind};

pub use export::{export_cxf, export_passkeys};

/// Why one credential was not converted; ends up in a [`crate::Warning`].
type Reason = &'static str;

pub(crate) fn import(bytes: &[u8], options: &ImportOptions<'_>) -> Result<Imported> {
    let mut warnings = Warnings::default();
    let mut json: Value = serde_json::from_slice(bytes).map_err(|e| json_error(Format::Cxf, &e))?;
    lenient_custom_fields(&mut json, &mut warnings);
    let header = Header::deserialize(&json).map_err(|e| json_error(Format::Cxf, &e))?;
    drop(json);
    if header.version.major != 1 {
        return Err(Error::Unsupported {
            format: Format::Cxf,
            reason: "CXF major version other than 1",
        });
    }
    let mut items = Vec::new();
    for account in &header.accounts {
        let tags = collection_tags(&account.collections);
        for src in &account.items {
            let extra = tags.get(&src.id).map_or(&[][..], Vec::as_slice);
            items.push(read::item(src, extra, items.len(), options, &mut warnings));
        }
    }
    Ok(Imported {
        items,
        warnings: warnings.0,
    })
}

/// The crate rejects the whole file for one `custom-fields` entry of an unknown or unparseable
/// type; such entries become text fields instead.
fn lenient_custom_fields(json: &mut Value, warnings: &mut Warnings) {
    let accounts = json.get_mut("accounts").and_then(Value::as_array_mut);
    for account in accounts.into_iter().flatten() {
        let items = account.get_mut("items").and_then(Value::as_array_mut);
        for item in items.into_iter().flatten() {
            let title = item
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let credentials = item.get_mut("credentials").and_then(Value::as_array_mut);
            for credential in credentials.into_iter().flatten() {
                if credential.get("type").and_then(Value::as_str) != Some("custom-fields") {
                    continue;
                }
                let fields = credential.get_mut("fields").and_then(Value::as_array_mut);
                for field in fields.into_iter().flatten() {
                    let readable = EditableFieldValue::<()>::deserialize(&*field).is_ok();
                    if !readable && field.get("value").is_some_and(Value::is_string) {
                        field["fieldType"] = Value::from("string");
                        warnings.push(&title, WarningKind::UnknownCustomFieldAsText);
                    }
                }
            }
        }
    }
}

/// Item id → titles of the collections holding it, one tag per path segment.
fn collection_tags(collections: &[Collection]) -> HashMap<&B64Url, Vec<String>> {
    let mut tags: HashMap<&B64Url, Vec<String>> = HashMap::new();
    let mut seen: HashSet<(&B64Url, String)> = HashSet::new();
    let mut stack: Vec<(&Collection, Vec<String>)> =
        collections.iter().map(|c| (c, Vec::new())).collect();
    while let Some((collection, mut path)) = stack.pop() {
        path.extend(text_opt(Some(&collection.title)));
        for linked in &collection.items {
            let entry = tags.entry(&linked.item).or_default();
            for tag in &path {
                if seen.insert((&linked.item, tag.clone())) {
                    entry.push(tag.clone());
                }
            }
        }
        for sub in collection.sub_collections.iter().flatten() {
            stack.push((sub, path.clone()));
        }
    }
    tags
}

fn from_secs(secs: u64) -> Timestamp {
    from_unix_secs(i64::try_from(secs).unwrap_or(i64::MAX))
}

fn to_secs(t: Timestamp) -> u64 {
    u64::try_from(t.0.div_euclid(1000)).unwrap_or(0)
}
