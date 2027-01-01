//! `rs-pass://<vault>/<item>/<field>` references (`docs/product/dev-secrets.md`), split into
//! percent-decoded segments (`%2F` for `/` in a title). What each segment matches is up to the
//! caller (CLI `service`, desktop AI agents).

use percent_encoding::percent_decode_str;

use crate::{CustomFieldId, CustomKind, FieldRef, Item, ItemKind};

const PREFIX: &str = "rs-pass://";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    pub vault: String,
    pub item: String,
    pub field: String,
}

impl Reference {
    /// `None` unless the text is the prefix and exactly three UTF-8 segments.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let body = text.strip_prefix(PREFIX)?;
        let mut parts = body
            .split('/')
            .map(|part| percent_decode_str(part).decode_utf8().ok());
        let (Some(Some(vault)), Some(Some(item)), Some(Some(field)), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return None;
        };
        Some(Self {
            vault: vault.into_owned(),
            item: item.into_owned(),
            field: field.into_owned(),
        })
    }
}

/// Resolve an exact stored scalar without exposing one-time-code seeds.
///
/// Supports scalar schema keys, notes, note body, custom fields by id or unique
/// label, and indexed list entries.
#[must_use]
pub fn stored_scalar<'a>(item: &'a Item, field: &str) -> Option<&'a str> {
    if let Some(label) = field.strip_prefix("custom-label:") {
        if label.is_empty() {
            return None;
        }
        let mut matches = item.custom.iter().filter(|field| field.label == label);
        return match (matches.next(), matches.next()) {
            (Some(field), None) if field.kind != CustomKind::Totp => Some(field.value.expose()),
            _ => None,
        };
    }
    if field.ends_with(']') {
        return list_entry(item, field);
    }
    if let Some(id) = field.strip_prefix("custom:") {
        let id = id.parse::<CustomFieldId>().ok()?;
        let mut matches = item.custom.iter().filter(|field| field.id == Some(id));
        return match (matches.next(), matches.next()) {
            (Some(field), None) if field.kind != CustomKind::Totp => Some(field.value.expose()),
            _ => None,
        };
    }
    if field == "notes" {
        return item.notes.as_ref().map(crate::SecretText::expose);
    }
    if let (ItemKind::Note(note), "body") = (&item.kind, field) {
        return Some(note.body.expose());
    }
    if matches!(
        (&item.kind, field),
        (ItemKind::Login(_), "totp") | (ItemKind::Totp(_), "uri")
    ) {
        return None;
    }
    match item.kind.field(field)? {
        FieldRef::Text(value) => value,
        FieldRef::Secret(value) => value.map(crate::SecretText::expose),
        FieldRef::List(_) | FieldRef::Urls(_) => None,
    }
}

fn list_entry<'a>(item: &'a Item, field: &str) -> Option<&'a str> {
    let (key, index) = field.strip_suffix(']')?.rsplit_once('[')?;
    if index.is_empty()
        || (index.starts_with('0') && index != "0")
        || !index.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    let index = index.parse::<usize>().ok()?;
    match item.kind.field(key)? {
        FieldRef::List(values) => values.get(index).map(String::as_str),
        FieldRef::Urls(values) => values.get(index).map(|value| value.url.as_str()),
        FieldRef::Text(_) | FieldRef::Secret(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn segments_are_percent_decoded_and_exactly_three() {
        let r = Reference::parse("rs-pass://ab12/CI%2FDeploy/password").expect("valid");
        assert_eq!(
            (r.vault.as_str(), r.item.as_str(), r.field.as_str()),
            ("ab12", "CI/Deploy", "password")
        );
        assert!(Reference::parse("rs-pass://ab12/item").is_none());
        assert!(Reference::parse("rs-pass://a/b/c/d").is_none());
        assert!(Reference::parse("https://a/b/c").is_none());
        assert!(Reference::parse("rs-pass://a/%FF/c").is_none());
    }
}
