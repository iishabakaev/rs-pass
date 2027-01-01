//! UI input to model item. Secrets missing from the input keep their stored value.

use std::collections::BTreeMap;

use rs_pass_model::{
    Address, CustomField as ModelCustom, FieldInput, FieldKey, FieldKind, Item, ItemId, ItemKind,
    ItemType, Note, SecretText, UrlMatch, UrlRule, VaultId,
};
use secrecy::SecretString;
use zeroize::Zeroizing;

use super::{CustomFieldInput, FieldValue, ItemInput, Kind, SecretInput, fields, find_custom, now};
use crate::error::{CommandResult, ErrorCode};

struct Source<'a> {
    fields: &'a BTreeMap<String, FieldValue>,
    secrets: &'a BTreeMap<String, SecretInput>,
    prev: Option<&'a ItemKind>,
    hide_while_locked: Option<bool>,
    /// Rule of login URLs sent without one (the vault's default).
    url_rule: UrlRule,
}

impl Source<'_> {
    fn text(&self, key: &str) -> Option<String> {
        match self.fields.get(key)? {
            FieldValue::Text(t) if key == "ssid" => Some(t.clone()).filter(|t| !t.is_empty()),
            FieldValue::Text(t) => Some(t.trim().to_owned()).filter(|t| !t.is_empty()),
            FieldValue::List(l) => Some(l.join("\n")).filter(|t| !t.is_empty()),
        }
    }

    fn list(&self, key: &str) -> Vec<String> {
        match self.fields.get(key) {
            Some(FieldValue::List(l)) => l
                .iter()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect(),
            Some(FieldValue::Text(t)) => t
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect(),
            None => Vec::new(),
        }
    }

    /// New value if sent (`""` clears); `None` keeps the stored one. A required secret must
    /// end up with a value.
    fn secret(&self, key: FieldKey) -> CommandResult<Option<FieldInput>> {
        let value = match self.secrets.get(key.key) {
            Some(SecretInput(v)) if v.is_empty() => None,
            Some(SecretInput(v)) => Some(secret_text(v)),
            None if self.prev.is_some() => return Ok(None),
            None => None,
        };
        if key.required && value.is_none() {
            return Err(ErrorCode::InvalidInput.into());
        }
        Ok(Some(FieldInput::Secret(value)))
    }
}

fn secret_text(value: &Zeroizing<String>) -> SecretText {
    SecretText::new(SecretString::from(value.as_str()))
}

/// Builds the item to store. `prev` is the current version on update; `url_rule`: rule of
/// login URLs that come without one (`Vault::default_url_rule`).
pub fn to_item(
    input: &ItemInput,
    prev: Option<&Item>,
    vault_id: VaultId,
    url_rule: UrlRule,
) -> CommandResult<Item> {
    let title = input.title.trim();
    if title.is_empty() {
        return Err(ErrorCode::InvalidInput.into());
    }
    let prev_kind = prev
        .map(|p| &p.kind)
        .filter(|k| super::Kind::from(k.item_type()) == input.kind);
    let src = Source {
        fields: &input.fields,
        secrets: &input.secrets,
        prev: prev_kind,
        hide_while_locked: input.hide_while_locked,
        url_rule,
    };
    let notes = Some(input.notes.as_str()).filter(|n| !n.is_empty());
    let kind = build_kind(input, &src)?;
    let notes = notes
        .filter(|_| input.kind != Kind::Note)
        .map(|n| SecretText::from(n.to_owned()));
    let timestamp = now();
    Ok(Item {
        id: prev.map_or_else(ItemId::new_random, |p| p.id),
        vault_id: prev.map_or(vault_id, |p| p.vault_id),
        title: title.to_owned(),
        tags: dedup(&input.tags),
        favorite: input.favorite,
        notes,
        custom: custom(&input.custom, prev),
        created: prev.map_or(timestamp, |p| p.created),
        modified: timestamp,
        kind,
        deleted_at: prev.and_then(|p| p.deleted_at),
        attachments: prev.map(|p| p.attachments.clone()).unwrap_or_default(),
    })
}

fn dedup(tags: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for tag in tags.iter().map(|t| t.trim()).filter(|t| !t.is_empty()) {
        if !out.iter().any(|t| t == tag) {
            out.push(tag.to_owned());
        }
    }
    out
}

/// Fields matched by id keep their stored id (and value, if none sent); new ones get an id
/// from the vault on save.
fn custom(input: &[CustomFieldInput], prev: Option<&Item>) -> Vec<ModelCustom> {
    input
        .iter()
        .map(|c| {
            let stored = prev
                .zip(c.id.as_deref())
                .and_then(|(p, id)| find_custom(p, id));
            let value = match (&c.value, stored) {
                (Some(SecretInput(v)), _) => secret_text(v),
                (None, Some(s)) => s.value.clone(),
                (None, None) => SecretText::from(String::new()),
            };
            ModelCustom {
                label: c.label.trim().to_owned(),
                kind: c.kind.into(),
                value,
                section: c
                    .section
                    .as_ref()
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty()),
                id: stored.and_then(|s| s.id),
            }
        })
        .collect()
}

/// Starts from the stored version, so values without a field key (passkeys, password history,
/// dismissals, billing address, identity title) stay.
fn build_kind(input: &ItemInput, src: &Source<'_>) -> CommandResult<ItemKind> {
    let item_type = ItemType::from(input.kind);
    if item_type == ItemType::Note {
        return Ok(ItemKind::Note(Note {
            body: SecretText::from(input.notes.clone()),
        }));
    }
    let mut kind = src
        .prev
        .cloned()
        .unwrap_or_else(|| ItemKind::blank(item_type));
    for key in item_type.field_keys() {
        let value = match key.kind {
            FieldKind::Text => FieldInput::Text(src.text(key.key)),
            FieldKind::List => FieldInput::List(src.list(key.key)),
            FieldKind::Urls => FieldInput::Urls(urls(src)?),
            FieldKind::Secret => match src.secret(*key)? {
                Some(value) => value,
                None => continue,
            },
        };
        kind.set_field(key.key, value)
            .map_err(|_| ErrorCode::InvalidInput)?;
    }
    finish(&mut kind, src)?;
    Ok(kind)
}

/// `urls` with the parallel `url_rules` (rule names, first URL = primary). A URL sent without a
/// rule keeps its stored one, else gets the vault default.
fn urls(src: &Source<'_>) -> CommandResult<Vec<UrlMatch>> {
    let prev = match src.prev {
        Some(ItemKind::Login(l)) => Some(l),
        _ => None,
    };
    let rules = match src.fields.get(fields::URL_RULES) {
        Some(FieldValue::List(names)) => names.clone(),
        _ => Vec::new(),
    };
    let raw = match src.fields.get("urls") {
        Some(FieldValue::List(l)) => l.clone(),
        Some(FieldValue::Text(t)) => t.lines().map(str::to_owned).collect(),
        None => Vec::new(),
    };
    raw.into_iter()
        .enumerate()
        .filter_map(|(i, url)| {
            let url = url.trim().to_owned();
            (!url.is_empty()).then_some((i, url))
        })
        .map(|(i, url)| {
            let rule = match rules.get(i).filter(|n| !n.is_empty()) {
                Some(name) => UrlRule::from_name(name).ok_or(ErrorCode::InvalidInput)?,
                None => prev
                    .and_then(|p| p.urls.iter().find(|u| u.url == url))
                    .map_or(src.url_rule, |u| u.rule),
            };
            Ok(UrlMatch { url, rule })
        })
        .collect()
}

/// Kind rules on top of the field values.
fn finish(kind: &mut ItemKind, src: &Source<'_>) -> CommandResult<()> {
    match kind {
        ItemKind::Login(l) => {
            if let Some(totp) = &l.totp {
                let totp = rs_pass_otp::normalize(totp, None, l.username.as_deref())?;
                l.totp = Some(totp);
            }
            if let Some(hide) = src.hide_while_locked {
                l.hide_while_locked = hide;
            }
        }
        ItemKind::Totp(t) => {
            let uri = rs_pass_otp::normalize(&t.uri, t.issuer.as_deref(), t.account.as_deref())?;
            let parsed = rs_pass_otp::parse_uri(uri)?;
            t.issuer = t.issuer.take().or(parsed.issuer);
            t.account = t.account.take().or(parsed.account);
            t.uri = parsed.uri;
        }
        ItemKind::Identity(i) if i.address.as_ref().is_some_and(Address::is_empty) => {
            i.address = None;
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use rs_pass_model::{Passkey, SecretBytes, Timestamp};

    use super::*;

    #[test]
    fn edit_keeps_stored_passkeys() -> CommandResult<()> {
        let input = ItemInput {
            kind: Kind::Login,
            title: "Example".into(),
            tags: Vec::new(),
            favorite: false,
            notes: String::new(),
            fields: BTreeMap::from([("username".into(), FieldValue::Text("alice".into()))]),
            secrets: BTreeMap::new(),
            custom: Vec::new(),
            hide_while_locked: None,
        };
        let mut prev = to_item(&input, None, VaultId::new_random(), UrlRule::Domain)?;
        if let ItemKind::Login(l) = &mut prev.kind {
            l.passkeys.push(Passkey {
                rp_id: "example.com".into(),
                user_handle: vec![1],
                user_name: "alice".into(),
                user_display_name: None,
                credential_id: vec![2; 16],
                private_key: SecretBytes::from(vec![3; 32]),
                sign_count: 4,
                created: Timestamp(5),
                discoverable: true,
            });
        }
        let edited = to_item(&input, Some(&prev), prev.vault_id, UrlRule::Domain)?;
        let ItemKind::Login(login) = &edited.kind else {
            panic!("edit changed the kind");
        };
        assert_eq!(login.passkeys.len(), 1);
        assert_eq!(
            super::super::detail(&edited, String::new()).passkeys[0].rp_id,
            "example.com"
        );
        Ok(())
    }

    #[test]
    fn url_rules_are_per_url_with_the_vault_default_for_new_ones() -> CommandResult<()> {
        let list = |v: &[&str]| FieldValue::List(v.iter().map(|s| (*s).to_owned()).collect());
        let mut input = ItemInput {
            kind: Kind::Login,
            title: "Sites".into(),
            tags: Vec::new(),
            favorite: false,
            notes: String::new(),
            fields: BTreeMap::from([
                (
                    "urls".into(),
                    list(&["https://a.example", " ", "b.example"]),
                ),
                ("url_rules".into(), list(&["starts-with", "exact", ""])),
            ]),
            secrets: BTreeMap::new(),
            custom: Vec::new(),
            hide_while_locked: None,
        };
        let rules = |item: &Item| match &item.kind {
            ItemKind::Login(l) => l.urls.iter().map(|u| (u.url.clone(), u.rule)).collect(),
            _ => Vec::new(),
        };
        let first = to_item(&input, None, VaultId::new_random(), UrlRule::Host)?;
        assert_eq!(
            rules(&first),
            vec![
                ("https://a.example".to_owned(), UrlRule::StartsWith),
                ("b.example".to_owned(), UrlRule::Host),
            ],
            "the empty row is dropped with its rule; no rule = default"
        );

        input.fields.remove("url_rules");
        let edited = to_item(&input, Some(&first), first.vault_id, UrlRule::Domain)?;
        assert_eq!(
            rules(&edited),
            rules(&first),
            "without rules the stored ones stay"
        );

        input
            .fields
            .insert("url_rules".into(), list(&["sometimes"]));
        let bad = to_item(&input, None, VaultId::new_random(), UrlRule::Domain);
        assert_eq!(bad.map(|_| ()).unwrap_err().code, ErrorCode::InvalidInput);
        Ok(())
    }
}
