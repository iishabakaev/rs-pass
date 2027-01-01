//! Building blocks shared by importers.

use rs_pass_model::{
    CustomField, CustomFieldId, CustomKind, Item, ItemId, ItemKind, SecretText, Timestamp,
};

use crate::{ImportOptions, Warning, WarningKind};

/// Fresh item in the target vault; timestamps default to `options.now`.
pub(crate) fn new_item(options: &ImportOptions<'_>, title: String, kind: ItemKind) -> Item {
    Item {
        id: ItemId::new_random(),
        vault_id: options.vault_id,
        title,
        tags: Vec::new(),
        favorite: false,
        notes: None,
        custom: Vec::new(),
        created: options.now,
        modified: options.now,
        kind,
        deleted_at: None,
        attachments: rs_pass_model::Attachments::default(),
    }
}

pub(crate) fn secret(value: &str) -> SecretText {
    SecretText::from(value.to_owned())
}

/// `Some(secret)` unless empty.
pub(crate) fn secret_opt(value: Option<&str>) -> Option<SecretText> {
    value.filter(|v| !v.is_empty()).map(secret)
}

/// `Some(owned)` unless empty or whitespace.
pub(crate) fn text_opt(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
}

pub(crate) fn custom(label: &str, kind: CustomKind, value: &str) -> CustomField {
    CustomField {
        label: label.to_owned(),
        kind,
        value: secret(value),
        section: None,
        id: Some(CustomFieldId::new_random()),
    }
}

/// Add a custom field unless `value` is empty.
pub(crate) fn push_custom(item: &mut Item, label: &str, kind: CustomKind, value: Option<&str>) {
    if let Some(v) = value.filter(|v| !v.is_empty()) {
        item.custom.push(custom(label, kind, v));
    }
}

/// RFC 3339 timestamp (`2024-01-31T12:00:00.000Z`).
pub(crate) fn parse_rfc3339(value: &str) -> Option<Timestamp> {
    value
        .parse::<jiff::Timestamp>()
        .ok()
        .map(|t| Timestamp(t.as_millisecond()))
}

pub(crate) fn from_unix_secs(secs: i64) -> Timestamp {
    Timestamp(secs.saturating_mul(1000))
}

/// Collects warnings, labelled by entry title or position.
#[derive(Debug, Default)]
pub(crate) struct Warnings(pub(crate) Vec<Warning>);

impl Warnings {
    pub(crate) fn push(&mut self, item: &str, kind: WarningKind) {
        self.0.push(Warning {
            item: item.to_owned(),
            kind,
        });
    }
}

/// Title for an entry without one: host of its first URL, else `#<position>`.
pub(crate) fn fallback_title(title: Option<&str>, url: Option<&str>, position: usize) -> String {
    if let Some(t) = text_opt(title) {
        return t;
    }
    url.and_then(host)
        .map_or_else(|| format!("#{}", position + 1), str::to_owned)
}

fn host(url: &str) -> Option<&str> {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let host = rest.split(['/', '?', '#']).next()?;
    let host = host.rsplit_once('@').map_or(host, |(_, h)| h);
    Some(host).filter(|h| !h.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fallback_title_uses_url_host() {
        assert_eq!(
            fallback_title(None, Some("https://u@a.example:8/x?y"), 0),
            "a.example:8"
        );
        assert_eq!(fallback_title(Some("  "), None, 4), "#5");
        assert_eq!(fallback_title(Some("Mail"), Some("https://x"), 0), "Mail");
    }
}
