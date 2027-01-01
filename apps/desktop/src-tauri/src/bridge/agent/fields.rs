//! Field names of `rs-pass://` references for AI agents: built-in keys (`password`, `username`,
//! …; `-` for `_`), `totp` (the current code, never the seed), `notes`, a note's `body`, custom
//! field labels (case-insensitive; a one-time-code custom field gives its current code).

use rs_pass_model::{CustomKind, FieldRef, Item, ItemKind, SecretText};
use secrecy::ExposeSecret as _;
use zeroize::Zeroizing;

use crate::agents::GrantField;
use crate::commands::items::unix_now;
use crate::item_view::totp_source;

const TOTP: &str = "totp";

/// Keys holding a one-time code seed; the code is offered as `totp` instead.
fn is_seed(kind: &ItemKind, key: &str) -> bool {
    matches!(
        (kind, key),
        (ItemKind::Login(_), "totp") | (ItemKind::Totp(_), "uri")
    )
}

/// Names of the fields that hold a value. Reads no value out of the item.
pub fn names(item: &Item) -> Vec<String> {
    let mut names: Vec<String> = item
        .kind
        .fields()
        .into_iter()
        .filter(|(key, value)| !is_seed(&item.kind, key.key) && has_value(*value))
        .map(|(key, _)| key.key.to_owned())
        .collect();
    if totp_source(item).is_ok_and(|s| !s.expose().is_empty()) {
        names.push(TOTP.to_owned());
    }
    if let ItemKind::Note(n) = &item.kind
        && !n.body.expose().is_empty()
    {
        names.push("body".to_owned());
    }
    if item.notes.as_ref().is_some_and(|n| !n.expose().is_empty()) {
        names.push("notes".to_owned());
    }
    names.extend(
        item.custom
            .iter()
            .filter(|c| !c.value.expose().is_empty())
            .map(|c| c.label.clone()),
    );
    names
}

fn has_value(value: FieldRef<'_>) -> bool {
    match value {
        FieldRef::Text(v) => v.is_some_and(|v| !v.is_empty()),
        FieldRef::List(l) => !l.is_empty(),
        FieldRef::Urls(u) => !u.is_empty(),
        FieldRef::Secret(s) => s.is_some_and(|s| !s.expose().is_empty()),
    }
}

/// Value of field `name`; `None` if the item has no such field or it is empty.
/// `name` as compared: trimmed, `-` read as `_`, lowercase.
pub fn key(name: &str) -> String {
    name.trim().replace('-', "_").to_lowercase()
}

/// The value and identity of the field actually selected, including built-in precedence.
pub fn resolved(item: &Item, name: &str) -> Option<(GrantField, Zeroizing<String>)> {
    let key = key(name);
    let mut identity = GrantField::BuiltIn(key.clone());
    let text = if key == TOTP {
        current_code(totp_source(item).ok()?)
    } else if is_seed(&item.kind, &key) {
        None
    } else if let Some(field) = item.kind.field(&key) {
        built_in(field)
    } else if key == "notes" {
        item.notes
            .as_ref()
            .map(|n| Zeroizing::new(n.expose().to_owned()))
    } else if let (ItemKind::Note(n), "body") = (&item.kind, key.as_str()) {
        Some(Zeroizing::new(n.body.expose().to_owned()))
    } else {
        let custom = item
            .custom
            .iter()
            .find(|c| c.label.trim().eq_ignore_ascii_case(name.trim()))?;
        identity = GrantField::Custom {
            id: custom.id,
            label: custom.label.trim().to_ascii_lowercase(),
        };
        match custom.kind {
            // The seed never leaves; an unreadable one gives nothing.
            CustomKind::Totp => current_code(&custom.value),
            _ => Some(Zeroizing::new(custom.value.expose().to_owned())),
        }
    };
    text.filter(|t| !t.is_empty())
        .map(|value| (identity, value))
}

fn current_code(seed: &SecretText) -> Option<Zeroizing<String>> {
    let code = rs_pass_otp::code(seed, unix_now()).ok()?;
    Some(Zeroizing::new(code.value.expose_secret().to_owned()))
}

fn built_in(field: FieldRef<'_>) -> Option<Zeroizing<String>> {
    Some(Zeroizing::new(match field {
        FieldRef::Text(v) => v?.to_owned(),
        FieldRef::Secret(s) => s?.expose().to_owned(),
        FieldRef::List(l) => l.join(", "),
        FieldRef::Urls(u) => u
            .iter()
            .map(|u| u.url.as_str())
            .collect::<Vec<_>>()
            .join(", "),
    }))
}
