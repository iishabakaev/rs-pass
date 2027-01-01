//! Items → one CXF header with one account. Unencrypted JSON: every secret in clear.

use credential_exchange_format::{
    Account, B64Url, Credential, EditableFieldString, Header, Item as CxfItem, NoteCredential,
    Version,
};
use rs_pass_model::{Item, ItemKind, Timestamp, VaultId};
use zeroize::Zeroizing;

use super::fields::{self, concealed, custom_credential};
use super::{api, card, document, identity, key, login, to_secs, wifi};
use crate::csv_export::kind_fields;
use crate::draft::Warnings;
use crate::{Error, Exported, Format, Result, WarningKind};

/// Exporter RP ID (`docs/tech/browser-extension.md` extension id domain).
const EXPORTER_RP_ID: &str = "rs-pass.dev";

/// CXF 1.0 JSON of `items`, with a warning for everything CXF cannot hold.
///
/// # Errors
/// [`Error::Parse`] only if JSON serialization fails.
pub fn export_cxf(items: &[Item], now: Timestamp) -> Result<Exported> {
    crate::operation_log::run("export", Format::Cxf, || {
        let mut warnings = Warnings::default();
        let account = items.first().map(|i| i.vault_id);
        let items = items
            .iter()
            .filter_map(|i| item(i, &mut warnings))
            .collect();
        encode(items, account, now, warnings)
    })
}

/// CXF payload for app-to-app exchange, with passkeys from active logins and their metadata.
/// Returns the number of passkeys in the payload. A zero count means there is nothing to send.
///
/// # Errors
/// [`Error::Parse`] if JSON serialization fails.
pub fn export_passkeys(items: &[Item], now: Timestamp) -> Result<(Exported, usize)> {
    crate::operation_log::run("export_passkeys", Format::Cxf, || export_active(items, now))
}

fn export_active(items: &[Item], now: Timestamp) -> Result<(Exported, usize)> {
    let mut warnings = Warnings::default();
    let mut count = 0;
    let entries = items
        .iter()
        .filter(|src| src.deleted_at.is_none())
        .filter_map(|src| {
            let ItemKind::Login(login) = &src.kind else {
                return None;
            };
            let mut credentials = login::passkeys_to_cxf(login, &src.title, &mut warnings);
            if credentials.is_empty() {
                return None;
            }
            count += credentials.len();
            if let Some(username) = login::username_to_cxf(login) {
                credentials.push(username);
            }
            let scope = login::scope_to_cxf(login, &src.title, &mut warnings);
            Some(item_with(src, scope, credentials))
        })
        .collect();
    let account = items.first().map(|i| i.vault_id);
    Ok((encode(entries, account, now, warnings)?, count))
}

fn encode(
    items: Vec<CxfItem>,
    vault: Option<VaultId>,
    now: Timestamp,
    warnings: Warnings,
) -> Result<Exported> {
    let account_id = vault.map_or([0; 16], |id| *id.as_bytes());
    let mut bytes = Zeroizing::new(Vec::with_capacity(items.len() * 512));
    let header = Header {
        version: Version { major: 1, minor: 0 },
        exporter_rp_id: EXPORTER_RP_ID.to_owned(),
        exporter_display_name: "rs-pass".to_owned(),
        timestamp: to_secs(now),
        accounts: vec![Account {
            id: B64Url::from(account_id.as_slice()),
            username: String::new(),
            email: String::new(),
            full_name: None,
            collections: Vec::new(),
            items,
            extensions: None,
        }],
    };
    serde_json::to_writer(&mut *bytes, &header).map_err(|_| Error::Parse {
        format: Format::Cxf,
        reason: "JSON writer failed".to_owned(),
    })?;
    Ok(Exported {
        bytes,
        warnings: warnings.0,
    })
}

fn item(src: &Item, warnings: &mut Warnings) -> Option<CxfItem> {
    let title = src.title.as_str();
    if !src.attachments.is_empty() {
        warnings.push(title, WarningKind::AttachmentsNotExported);
    }
    let mut scope = None;
    let mut credentials = Vec::new();
    match &src.kind {
        ItemKind::Login(l) => {
            let (s, c) = login::to_cxf(l, title, warnings);
            scope = s;
            credentials = c;
        }
        ItemKind::Note(n) => credentials.push(note(n.body.expose())),
        ItemKind::Wifi(w) => credentials.push(wifi::to_cxf(w)),
        ItemKind::IdDocument(d) => credentials = document::to_cxf(d),
        ItemKind::ApiCredential(a) => credentials = api::to_cxf(a),
        ItemKind::Card(c) => credentials.push(card::to_cxf(c, title, warnings)),
        ItemKind::Identity(i) => credentials = identity::to_cxf(i),
        ItemKind::Totp(t) => credentials.push(login::totp(&t.uri, title, warnings)),
        ItemKind::SshKey(k) => match key::to_cxf(k) {
            Ok(c) => {
                credentials.push(c);
                if !k.hosts.is_empty() {
                    warnings.push(title, WarningKind::SshHostsNotExported);
                }
                if k.passphrase.is_some() {
                    warnings.push(title, WarningKind::SshKeyExportedDecrypted);
                }
            }
            Err(reason) => {
                warnings.push(title, WarningKind::SshKeyNotExported { reason });
                return None;
            }
        },
        kind @ (ItemKind::AgeKey(_)
        | ItemKind::OpenbaoCredential(_)
        | ItemKind::BankAccount(_)
        | ItemKind::SoftwareLicense(_)
        | ItemKind::CryptoWallet(_)) => {
            warnings.push(title, WarningKind::NoCxfType);
            let values = kind_fields(kind)
                .iter()
                .map(|(label, value)| concealed(label, value))
                .collect();
            credentials.push(custom_credential(None, values));
        }
    }
    if let Some(notes) = src.notes.as_ref().filter(|n| !n.expose().is_empty()) {
        credentials.push(note(notes.expose()));
    }
    credentials.extend(fields::to_cxf(&src.custom, title, warnings));
    Some(item_with(src, scope, credentials))
}

fn item_with(
    src: &Item,
    scope: Option<credential_exchange_format::CredentialScope>,
    credentials: Vec<Credential>,
) -> CxfItem {
    CxfItem {
        id: B64Url::from(src.id.as_bytes().as_slice()),
        creation_at: Some(to_secs(src.created)),
        modified_at: Some(to_secs(src.modified)),
        title: src.title.clone(),
        subtitle: None,
        favorite: src.favorite.then_some(true),
        scope,
        credentials,
        tags: (!src.tags.is_empty()).then(|| src.tags.clone()),
        extensions: None,
    }
}

fn note(text: &str) -> Credential {
    Credential::Note(Box::new(NoteCredential {
        content: EditableFieldString(text.to_owned()).into(),
    }))
}
