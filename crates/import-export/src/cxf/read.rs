//! One CXF item → one rs-pass item. The credentials decide the kind; whatever the kind does
//! not use becomes custom fields or a warning.

use std::collections::HashSet;

use credential_exchange_format::{Credential, Item as CxfItem};
use rs_pass_model::{CustomKind, Item, ItemKind, Note, UrlMatch, UrlRule};

use super::{api, card, document, fields, from_secs, identity, key, login, otp, wifi};
use crate::ImportOptions;
use crate::WarningKind;
use crate::draft::{Warnings, custom, fallback_title, new_item, secret};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Primary {
    Login,
    ApiCredential,
    Wifi,
    IdDocument,
    Card,
    Identity,
    SshKey,
    Totp,
    Note,
}

pub(super) fn item(
    src: &CxfItem,
    collection_tags: &[String],
    position: usize,
    options: &ImportOptions<'_>,
    warnings: &mut Warnings,
) -> Item {
    // Web URLs match by domain; Android apps become `androidapp://<package>` (exact package).
    let urls: Vec<UrlMatch> = src
        .scope
        .iter()
        .flat_map(|s| {
            let web = s.urls.iter().map(|u| UrlMatch {
                url: u.clone(),
                rule: UrlRule::Domain,
            });
            let apps = s.android_apps.iter().map(|a| UrlMatch {
                url: format!("androidapp://{}", a.bundle_id),
                rule: UrlRule::Exact,
            });
            web.chain(apps)
        })
        .collect();
    let title = fallback_title(
        Some(&src.title),
        urls.first().map(|u| u.url.as_str()),
        position,
    );
    let mut item = new_item(options, title, ItemKind::Note(Note { body: secret("") }));
    item.created = src.creation_at.map_or(options.now, from_secs);
    item.modified = src.modified_at.map_or(item.created, from_secs);
    item.favorite = src.favorite.unwrap_or(false);
    let mut seen = HashSet::new();
    for tag in src.tags.iter().flatten().chain(collection_tags) {
        if !tag.trim().is_empty() && seen.insert(tag.as_str()) {
            item.tags.push(tag.clone());
        }
    }
    let mut used = vec![false; src.credentials.len()];
    let primary = primary(src);
    item.kind = kind(primary, &src.credentials, &mut used, &mut item, warnings);
    match &mut item.kind {
        ItemKind::Login(l) => l.urls.extend(urls),
        _ => {
            for url in &urls {
                item.custom.push(custom("URL", CustomKind::Url, &url.url));
            }
        }
    }
    for (credential, used) in src.credentials.iter().zip(&used) {
        if !used {
            extra(&mut item, credential, warnings);
        }
    }
    metadata(&mut item, src, warnings);
    item
}

fn primary(src: &CxfItem) -> Primary {
    let has = |f: fn(&Credential) -> bool| src.credentials.iter().any(f);
    let has_urls = src
        .scope
        .as_ref()
        .is_some_and(|s| !s.urls.is_empty() || !s.android_apps.is_empty());
    let api_key = has(|c| matches!(c, Credential::ApiKey(_)));
    let wifi = has(|c| matches!(c, Credential::Wifi(_)));
    let document = has(document::is_document);
    let login = has(|c| {
        matches!(
            c,
            Credential::BasicAuth(_) | Credential::Passkey(_) | Credential::GeneratedPassword(_)
        )
    });
    if login || (has_urls && !api_key && !wifi && !document) {
        Primary::Login
    } else if api_key {
        Primary::ApiCredential
    } else if wifi {
        Primary::Wifi
    } else if has(|c| matches!(c, Credential::CreditCard(_))) {
        Primary::Card
    } else if document {
        Primary::IdDocument
    } else if has(|c| {
        identity::is_extras(c) || matches!(c, Credential::PersonName(_) | Credential::Address(_))
    }) {
        Primary::Identity
    } else if has(|c| matches!(c, Credential::SshKey(_))) {
        Primary::SshKey
    } else if has(|c| matches!(c, Credential::Totp(_))) {
        Primary::Totp
    } else {
        Primary::Note
    }
}

/// Builds the kind from the credentials it uses. An SSH key or TOTP that does not convert
/// leaves a note (with a warning) so the rest of the item still imports.
fn kind(
    primary: Primary,
    credentials: &[Credential],
    used: &mut [bool],
    item: &mut Item,
    warnings: &mut Warnings,
) -> ItemKind {
    let title = item.title.clone();
    let kind = match primary {
        Primary::Login => Some(ItemKind::Login(login::from_cxf(
            credentials,
            used,
            item.created,
            &title,
            warnings,
        ))),
        Primary::ApiCredential => Some(ItemKind::ApiCredential(api::from_cxf(
            credentials,
            used,
            &mut item.custom,
        ))),
        Primary::Wifi => {
            take(credentials, used, |c| wifi::from_cxf(c, &mut item.custom)).map(ItemKind::Wifi)
        }
        Primary::IdDocument => {
            document::from_cxf(credentials, used, &mut item.custom).map(ItemKind::IdDocument)
        }
        Primary::Identity => {
            let identity = identity::from_cxf(credentials, used, &mut item.custom);
            Some(ItemKind::Identity(Box::new(identity)))
        }
        Primary::Card => take(credentials, used, |c| match c {
            Credential::CreditCard(c) => Some(card::from_cxf(c)),
            _ => None,
        })
        .map(|(card, extra)| {
            item.custom.extend(extra);
            ItemKind::Card(card)
        }),
        Primary::SshKey => take(credentials, used, |c| match c {
            Credential::SshKey(k) => Some(key::from_cxf(k)),
            _ => None,
        })
        .and_then(|r| {
            r.map_err(|reason| warnings.push(&title, WarningKind::SshKeyNotImported { reason }))
                .ok()
        })
        .map(|(key, extra)| {
            item.custom.extend(extra);
            ItemKind::SshKey(key)
        }),
        Primary::Totp => take(credentials, used, |c| match c {
            Credential::Totp(t) => Some(otp::to_model(t)),
            _ => None,
        })
        .and_then(|r| {
            r.map_err(|reason| warnings.push(&title, WarningKind::TotpNotImported { reason }))
                .ok()
        })
        .map(ItemKind::Totp),
        Primary::Note => None,
    };
    kind.unwrap_or_else(|| empty_note(credentials, used))
}

/// Converts the first credential `pick` accepts and marks it used.
fn take<R>(
    credentials: &[Credential],
    used: &mut [bool],
    mut pick: impl FnMut(&Credential) -> Option<R>,
) -> Option<R> {
    credentials
        .iter()
        .zip(used.iter_mut())
        .find_map(|(c, used)| {
            let out = pick(c)?;
            *used = true;
            Some(out)
        })
}

/// Note whose body is the first unused `note` credential.
fn empty_note(credentials: &[Credential], used: &mut [bool]) -> ItemKind {
    let body = credentials
        .iter()
        .zip(used.iter_mut())
        .find_map(|(c, used)| match c {
            Credential::Note(n) if !*used => {
                *used = true;
                Some(fields::value(Some(&n.content)).unwrap_or_default())
            }
            _ => None,
        })
        .unwrap_or_default();
    ItemKind::Note(Note {
        body: secret(&body),
    })
}

/// A credential the kind did not use.
fn extra(item: &mut Item, credential: &Credential, warnings: &mut Warnings) {
    let title = item.title.clone();
    match credential {
        Credential::Note(n) => {
            let text = fields::value(Some(&n.content)).unwrap_or_default();
            match &mut item.notes {
                None => item.notes = Some(secret(&text)),
                Some(_) => item.custom.push(custom("Note", CustomKind::Text, &text)),
            }
        }
        Credential::Totp(t) => match otp::to_model(t) {
            Ok(totp) => item
                .custom
                .push(custom("TOTP", CustomKind::Totp, totp.uri.expose())),
            Err(reason) => warnings.push(&title, WarningKind::TotpNotImported { reason }),
        },
        Credential::CustomFields(c) => item.custom.extend(fields::from_custom(c)),
        Credential::GeneratedPassword(g) => {
            item.custom.push(custom(
                "Generated password",
                CustomKind::Hidden,
                &g.password,
            ));
        }
        Credential::SshKey(_) | Credential::Passkey(_) => {
            warnings.push(&title, WarningKind::AdditionalKeyNotImported);
        }
        Credential::File(_) => warnings.push(&title, WarningKind::AttachmentNotImported),
        Credential::ItemReference(_) => warnings.push(&title, WarningKind::ItemLinkNotImported),
        Credential::Unknown { ty, .. } => {
            let flat = fields::flatten(credential);
            let kind = ty.clone();
            let warning = if flat.is_empty() {
                WarningKind::UnknownCredentialSkipped { kind }
            } else {
                WarningKind::UnknownCredentialAsCustomFields { kind }
            };
            warnings.push(&title, warning);
            item.custom.extend(flat);
        }
        _ => item.custom.extend(fields::flatten(credential)),
    }
}

/// Subtitle (unless it repeats the title or username), Android apps and extensions.
fn metadata(item: &mut Item, src: &CxfItem, warnings: &mut Warnings) {
    let username = match &item.kind {
        ItemKind::Login(l) => l.username.as_deref(),
        _ => None,
    };
    if let Some(subtitle) = src.subtitle.as_deref().map(str::trim)
        && !subtitle.is_empty()
        && subtitle != item.title
        && Some(subtitle) != username
    {
        item.custom
            .push(custom("Subtitle", CustomKind::Text, subtitle));
    }
    if src.extensions.as_ref().is_some_and(|e| !e.is_empty()) {
        warnings.push(&item.title, WarningKind::ExtensionsNotImported);
    }
}
