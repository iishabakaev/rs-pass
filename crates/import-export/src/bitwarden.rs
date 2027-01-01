//! Bitwarden unencrypted JSON export.

mod passkey;

use std::collections::HashMap;

use rs_pass_model::{
    Address, Card, CustomKind, Identity, Item, ItemKind, Login, Note, PasswordHistoryEntry, SshKey,
    Timestamp, UrlMatch, UrlRule,
};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::draft::{
    Warnings, fallback_title, new_item, parse_rfc3339, push_custom, secret, secret_opt, text_opt,
};
use crate::{Error, Format, ImportOptions, Imported, Result, WarningKind, totp};

type Secret = Option<Zeroizing<String>>;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Export {
    #[serde(default)]
    encrypted: bool,
    #[serde(default)]
    folders: Vec<Folder>,
    #[serde(default)]
    items: Vec<BwItem>,
}

#[derive(Deserialize)]
struct Folder {
    id: String,
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BwItem {
    #[serde(rename = "type")]
    kind: u8,
    name: Option<String>,
    notes: Secret,
    #[serde(default)]
    favorite: bool,
    folder_id: Option<String>,
    #[serde(default)]
    fields: Vec<Field>,
    login: Option<BwLogin>,
    card: Option<BwCard>,
    identity: Option<BwIdentity>,
    ssh_key: Option<BwSshKey>,
    #[serde(default)]
    password_history: Vec<History>,
    creation_date: Option<String>,
    revision_date: Option<String>,
}

#[derive(Deserialize)]
struct Field {
    name: Option<String>,
    value: Secret,
    #[serde(rename = "type", default)]
    kind: u8,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BwLogin {
    #[serde(default)]
    uris: Vec<Uri>,
    username: Option<String>,
    password: Secret,
    totp: Secret,
    #[serde(default)]
    fido2_credentials: Vec<passkey::Fido2Credential>,
}

#[derive(Deserialize)]
struct Uri {
    uri: Option<String>,
    #[serde(rename = "match")]
    rule: Option<u8>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BwCard {
    cardholder_name: Option<String>,
    brand: Option<String>,
    number: Secret,
    exp_month: Option<String>,
    exp_year: Option<String>,
    code: Secret,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BwIdentity {
    title: Option<String>,
    first_name: Option<String>,
    middle_name: Option<String>,
    last_name: Option<String>,
    address1: Option<String>,
    address2: Option<String>,
    address3: Option<String>,
    city: Option<String>,
    state: Option<String>,
    postal_code: Option<String>,
    country: Option<String>,
    company: Option<String>,
    email: Option<String>,
    phone: Option<String>,
    ssn: Secret,
    username: Option<String>,
    passport_number: Secret,
    license_number: Secret,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BwSshKey {
    private_key: Secret,
    public_key: Option<String>,
    key_fingerprint: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct History {
    last_used_date: Option<String>,
    password: Secret,
}

fn expose(s: &Secret) -> Option<&str> {
    s.as_deref().map(String::as_str)
}

pub(crate) fn json_error(format: Format, e: &serde_json::Error) -> Error {
    Error::Parse {
        format,
        reason: format!(
            "{:?} error at line {}, column {}",
            e.classify(),
            e.line(),
            e.column()
        ),
    }
}

pub(crate) fn import(bytes: &[u8], options: &ImportOptions<'_>) -> Result<Imported> {
    let export: Export =
        serde_json::from_slice(bytes).map_err(|e| json_error(Format::BitwardenJson, &e))?;
    if export.encrypted {
        return Err(Error::Unsupported {
            format: Format::BitwardenJson,
            reason: "encrypted export; export unencrypted JSON from Bitwarden",
        });
    }
    let folders: HashMap<&str, &str> = export
        .folders
        .iter()
        .map(|f| (f.id.as_str(), f.name.as_str()))
        .collect();
    let mut warnings = Warnings::default();
    let mut items = Vec::with_capacity(export.items.len());
    for (position, bw) in export.items.iter().enumerate() {
        let url = bw
            .login
            .as_ref()
            .and_then(|l| l.uris.first())
            .and_then(|u| u.uri.as_deref());
        let title = fallback_title(bw.name.as_deref(), url, position);
        if let Some(item) = map_item(bw, title, &folders, options, &mut warnings) {
            items.push(item);
        }
    }
    Ok(Imported {
        items,
        warnings: warnings.0,
    })
}

fn map_item(
    bw: &BwItem,
    title: String,
    folders: &HashMap<&str, &str>,
    options: &ImportOptions<'_>,
    warnings: &mut Warnings,
) -> Option<Item> {
    let created = bw
        .creation_date
        .as_deref()
        .and_then(parse_rfc3339)
        .unwrap_or(options.now);
    let kind = item_kind(bw, &title, created, warnings)?;
    let mut item = new_item(options, title, kind);
    if bw.kind != 2 {
        item.notes = secret_opt(expose(&bw.notes));
    }
    item.favorite = bw.favorite;
    if let Some(folder) = bw.folder_id.as_deref().and_then(|id| folders.get(id)) {
        item.tags.push((*folder).to_owned());
    }
    item.created = created;
    item.modified = bw
        .revision_date
        .as_deref()
        .and_then(parse_rfc3339)
        .unwrap_or(item.created);
    custom_fields(&mut item, bw, warnings);
    if let Some(id) = bw.identity.as_ref() {
        identity_fields(&mut item, id);
    }
    Some(item)
}

fn item_kind(
    bw: &BwItem,
    title: &str,
    created: Timestamp,
    warnings: &mut Warnings,
) -> Option<ItemKind> {
    let kind = match bw.kind {
        1 => ItemKind::Login(login(bw, title, created, warnings)),
        2 => ItemKind::Note(Note {
            body: secret(expose(&bw.notes).unwrap_or_default()),
        }),
        3 => ItemKind::Card(card(bw.card.as_ref())),
        4 => ItemKind::Identity(Box::new(identity(bw.identity.as_ref()))),
        5 => {
            let Some(key) = ssh_key(bw.ssh_key.as_ref()) else {
                warnings.push(title, WarningKind::SshKeyWithoutPrivateKeySkipped);
                return None;
            };
            ItemKind::SshKey(key)
        }
        other => {
            warnings.push(
                title,
                WarningKind::UnknownItemType {
                    kind: other.to_string(),
                },
            );
            return None;
        }
    };
    Some(kind)
}

/// Identity fields Bitwarden has and `Identity` does not: kept as custom fields.
fn identity_fields(item: &mut Item, id: &BwIdentity) {
    push_custom(item, "SSN", CustomKind::Hidden, expose(&id.ssn));
    push_custom(
        item,
        "Passport number",
        CustomKind::Hidden,
        expose(&id.passport_number),
    );
    push_custom(
        item,
        "License number",
        CustomKind::Hidden,
        expose(&id.license_number),
    );
    push_custom(item, "Username", CustomKind::Text, id.username.as_deref());
}

fn custom_fields(item: &mut Item, bw: &BwItem, warnings: &mut Warnings) {
    for field in &bw.fields {
        let label = field.name.as_deref().unwrap_or("Field");
        let kind = match field.kind {
            0 | 2 => CustomKind::Text,
            1 => CustomKind::Hidden,
            _ => {
                warnings.push(
                    &item.title,
                    WarningKind::LinkedFieldSkipped {
                        label: label.to_owned(),
                    },
                );
                continue;
            }
        };
        push_custom(item, label, kind, expose(&field.value));
    }
}

fn login(bw: &BwItem, title: &str, created: Timestamp, warnings: &mut Warnings) -> Login {
    let Some(l) = bw.login.as_ref() else {
        return Login::default();
    };
    let passkeys = l
        .fido2_credentials
        .iter()
        .filter_map(|c| {
            let passkey = passkey::to_model(c, created);
            if passkey.is_none() {
                warnings.push(title, WarningKind::PasskeyUnsupported);
            }
            passkey
        })
        .collect();
    let totp = expose(&l.totp).and_then(|raw| {
        let uri = totp::to_uri(raw, Some(title), l.username.as_deref());
        if uri.is_none() {
            warnings.push(title, WarningKind::UnrecognizedTotpSkipped);
        }
        uri
    });
    let urls = l
        .uris
        .iter()
        .filter_map(|u| url_match(u, title, warnings))
        .collect();
    let password_history = bw
        .password_history
        .iter()
        .filter_map(|h| {
            Some(PasswordHistoryEntry {
                password: secret_opt(expose(&h.password))?,
                replaced: h.last_used_date.as_deref().and_then(parse_rfc3339)?,
            })
        })
        .collect();
    Login {
        urls,
        username: text_opt(l.username.as_deref()),
        password: secret_opt(expose(&l.password)),
        totp,
        password_history,
        passkeys,
        ..Login::default()
    }
}

fn url_match(uri: &Uri, title: &str, warnings: &mut Warnings) -> Option<UrlMatch> {
    let url = text_opt(uri.uri.as_deref())?;
    let rule = match uri.rule {
        None | Some(0) => UrlRule::Domain,
        Some(1) => UrlRule::Host,
        Some(3) => UrlRule::Exact,
        Some(2) => UrlRule::StartsWith,
        Some(4) => UrlRule::Regex,
        Some(5) => UrlRule::Never,
        Some(_) => {
            warnings.push(title, WarningKind::UnknownUrlMatchAsDomain);
            UrlRule::Domain
        }
    };
    Some(UrlMatch { url, rule })
}

fn card(c: Option<&BwCard>) -> Card {
    let Some(c) = c else {
        return Card::default();
    };
    let expiry = match (
        text_opt(c.exp_month.as_deref()),
        text_opt(c.exp_year.as_deref()),
    ) {
        (Some(m), Some(y)) => Some(format!("{m:0>2}/{y}")),
        _ => None,
    };
    Card {
        holder: text_opt(c.cardholder_name.as_deref()),
        number: secret_opt(expose(&c.number)),
        brand: text_opt(c.brand.as_deref()),
        expiry,
        cvv: secret_opt(expose(&c.code)),
        pin: None,
        billing_address: None,
        dismissed: Vec::new(),
    }
}

fn identity(i: Option<&BwIdentity>) -> Identity {
    let Some(i) = i else {
        return Identity::default();
    };
    let street: Vec<&str> = [&i.address1, &i.address2, &i.address3]
        .into_iter()
        .filter_map(|l| l.as_deref().filter(|l| !l.trim().is_empty()))
        .collect();
    let address = Address {
        street: (!street.is_empty()).then(|| street.join("\n")),
        city: text_opt(i.city.as_deref()),
        region: text_opt(i.state.as_deref()),
        postal_code: text_opt(i.postal_code.as_deref()),
        country: text_opt(i.country.as_deref()),
    };
    let has_address = address.street.is_some()
        || address.city.is_some()
        || address.region.is_some()
        || address.postal_code.is_some()
        || address.country.is_some();
    Identity {
        title: text_opt(i.title.as_deref()),
        first_name: text_opt(i.first_name.as_deref()),
        middle_name: text_opt(i.middle_name.as_deref()),
        last_name: text_opt(i.last_name.as_deref()),
        email: text_opt(i.email.as_deref()),
        phone: text_opt(i.phone.as_deref()),
        company: text_opt(i.company.as_deref()),
        birth_date: None,
        address: has_address.then_some(address),
    }
}

fn ssh_key(k: Option<&BwSshKey>) -> Option<SshKey> {
    let k = k?;
    let public_key = text_opt(k.public_key.as_deref()).unwrap_or_default();
    let algorithm = public_key
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_owned();
    Some(SshKey {
        private_key: secret_opt(expose(&k.private_key))?,
        public_key,
        fingerprint: text_opt(k.key_fingerprint.as_deref()).unwrap_or_default(),
        algorithm,
        passphrase: None,
        hosts: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use rs_pass_model::{Timestamp, VaultId};

    use super::*;

    const FIXTURE: &[u8] = include_bytes!("../tests/fixtures/bitwarden.json");

    fn options() -> ImportOptions<'static> {
        ImportOptions {
            vault_id: VaultId::new_random(),
            now: Timestamp(42),
            password: None,
            keyfile: None,
        }
    }

    fn by_title<'a>(items: &'a [Item], title: &str) -> Option<&'a Item> {
        items.iter().find(|i| i.title == title)
    }

    #[test]
    fn maps_all_item_types() -> Result<()> {
        let out = import(FIXTURE, &options())?;
        assert_eq!(out.items.len(), 5);
        let mail = by_title(&out.items, "Mail").ok_or(Error::WrongPassword)?;
        let ItemKind::Login(login) = &mail.kind else {
            return Err(Error::WrongPassword);
        };
        assert_eq!(login.username.as_deref(), Some("alice"));
        assert_eq!(
            login
                .password
                .as_ref()
                .map(rs_pass_model::SecretText::expose),
            Some("hunter2")
        );
        assert!(
            login
                .totp
                .as_ref()
                .is_some_and(|t| t.expose().starts_with("otpauth://totp/"))
        );
        assert_eq!(login.urls.len(), 2);
        assert_eq!(login.urls.get(1).map(|u| u.rule), Some(UrlRule::Exact));
        assert_eq!(login.password_history.len(), 1);
        assert_eq!(mail.tags, ["Work"]);
        assert!(mail.favorite);
        assert_eq!(mail.custom.len(), 2);
        assert_eq!(mail.created, Timestamp(1_704_067_200_000));
        let kinds: Vec<_> = out.items.iter().map(|i| i.kind.item_type()).collect();
        assert_eq!(kinds.len(), 5);
        Ok(())
    }

    #[test]
    fn every_bitwarden_uri_match_type_maps_to_a_rule() {
        let rule = |m: Option<u8>| {
            let mut warnings = Warnings::default();
            let uri = Uri {
                uri: Some("https://example.com".into()),
                rule: m,
            };
            (
                url_match(&uri, "t", &mut warnings).map(|u| u.rule),
                warnings.0.is_empty(),
            )
        };
        assert_eq!(rule(None), (Some(UrlRule::Domain), true));
        assert_eq!(rule(Some(0)), (Some(UrlRule::Domain), true));
        assert_eq!(rule(Some(1)), (Some(UrlRule::Host), true));
        assert_eq!(rule(Some(2)), (Some(UrlRule::StartsWith), true));
        assert_eq!(rule(Some(3)), (Some(UrlRule::Exact), true));
        assert_eq!(rule(Some(4)), (Some(UrlRule::Regex), true));
        assert_eq!(rule(Some(5)), (Some(UrlRule::Never), true));
        assert_eq!(rule(Some(9)), (Some(UrlRule::Domain), false));
    }

    #[test]
    fn card_identity_and_note_fields() -> Result<()> {
        let out = import(FIXTURE, &options())?;
        let card = by_title(&out.items, "Visa").ok_or(Error::WrongPassword)?;
        let ItemKind::Card(c) = &card.kind else {
            return Err(Error::WrongPassword);
        };
        assert_eq!(c.expiry.as_deref(), Some("03/2030"));
        assert_eq!(c.last4().as_deref(), Some("1111"));
        let me = by_title(&out.items, "Me").ok_or(Error::WrongPassword)?;
        let ItemKind::Identity(id) = &me.kind else {
            return Err(Error::WrongPassword);
        };
        assert_eq!(
            id.address.as_ref().and_then(|a| a.street.as_deref()),
            Some("1 Main St\nApt 2")
        );
        assert!(
            me.custom
                .iter()
                .any(|f| f.label == "SSN" && f.kind == CustomKind::Hidden)
        );
        let note = by_title(&out.items, "Wifi").ok_or(Error::WrongPassword)?;
        assert!(matches!(&note.kind, ItemKind::Note(n) if n.body.expose() == "pw: abc"));
        assert!(note.notes.is_none());
        Ok(())
    }

    #[test]
    fn unusable_passkey_and_linked_field_warn_and_keep_the_login() -> Result<()> {
        let out = import(FIXTURE, &options())?;
        assert!(
            out.warnings
                .iter()
                .any(|w| w.item == "Mail" && w.kind == WarningKind::PasskeyUnsupported)
        );
        assert!(by_title(&out.items, "Mail").is_some());
        assert!(
            out.warnings
                .iter()
                .any(|w| w.kind.to_string().contains("linked"))
        );
        assert!(
            out.warnings
                .iter()
                .all(|w| !w.kind.to_string().contains("hunter2"))
        );
        Ok(())
    }

    #[test]
    fn rejects_encrypted_and_malformed() {
        assert!(matches!(
            import(br#"{"encrypted":true,"items":[]}"#, &options()),
            Err(Error::Unsupported { .. })
        ));
        let err = import(br#"{"items":[{"type":"secret-value"}]}"#, &options()).err();
        assert!(
            matches!(&err, Some(Error::Parse { reason, .. }) if !reason.contains("secret-value"))
        );
    }
}
