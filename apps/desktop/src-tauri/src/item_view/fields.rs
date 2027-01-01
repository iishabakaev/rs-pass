//! Item fields as IPC values over the model field table (mirrored by
//! `ui/src/features/items/types/kinds.ts`).

use std::collections::BTreeMap;

use rs_pass_model::{FieldRef, ItemKind, SecretText};

use super::FieldValue;

/// Rule names parallel to the login `urls` (`UrlRule::name`).
pub const URL_RULES: &str = "url_rules";

/// Plain fields and the keys of secrets that hold a non-empty value.
pub fn read(kind: &ItemKind) -> (BTreeMap<String, FieldValue>, Vec<String>) {
    let mut fields = BTreeMap::new();
    let mut present = Vec::new();
    let mut put = |key: &str, value: Option<FieldValue>| {
        if let Some(value) = value {
            fields.insert(key.to_owned(), value);
        }
    };
    for (key, value) in kind.fields() {
        match value {
            FieldRef::Text(v) => put(
                key.key,
                v.filter(|v| !v.is_empty())
                    .map(|v| FieldValue::Text(v.to_owned())),
            ),
            FieldRef::List(values) => put(key.key, list(values.to_vec())),
            FieldRef::Urls(urls) => {
                put(key.key, list(urls.iter().map(|u| u.url.clone()).collect()));
                let rules = urls.iter().map(|u| u.rule.name().to_owned()).collect();
                put(URL_RULES, list(rules));
            }
            FieldRef::Secret(s) => {
                if s.is_some_and(|s| !s.expose().is_empty()) {
                    present.push(key.key.to_owned());
                }
            }
        }
    }
    (fields, present)
}

fn list(values: Vec<String>) -> Option<FieldValue> {
    (!values.is_empty()).then_some(FieldValue::List(values))
}

pub fn secret<'a>(kind: &'a ItemKind, key: &str) -> Option<&'a SecretText> {
    match kind.field(key)? {
        FieldRef::Secret(s) => s,
        _ => None,
    }
}

pub fn note_body(kind: &ItemKind) -> Option<&SecretText> {
    match kind {
        ItemKind::Note(n) => Some(&n.body),
        _ => None,
    }
}

pub fn totp_uri(kind: &ItemKind) -> Option<&SecretText> {
    match kind {
        ItemKind::Login(l) => l.totp.as_ref(),
        ItemKind::Totp(t) => Some(&t.uri),
        _ => None,
    }
}
