//! Logins: `basic-auth`, `passkey`, `totp` and `generated-password` credentials plus the item
//! scope (URLs).

use credential_exchange_format::{
    AndroidAppIdCredential, B64Url, BasicAuthCredential, Credential, CredentialScope,
    EditableFieldConcealedString, EditableFieldString, Fido2Extensions, PasskeyCredential,
};
use rs_pass_model::{Login, Passkey, SecretBytes, SecretText, Timestamp, UrlRule};

use super::fields::{concealed, custom_credential, field, value};
use super::{key, otp};
use crate::WarningKind;
use crate::draft::{Warnings, secret_opt, text_opt};

/// Takes the first `basic-auth`, every passkey and the first `totp`; a `generated-password`
/// fills a missing password. Marks what it used in `used`.
pub(super) fn from_cxf(
    credentials: &[Credential],
    used: &mut [bool],
    created: Timestamp,
    title: &str,
    warnings: &mut Warnings,
) -> Login {
    let mut login = Login::default();
    let mut basic = false;
    let has_basic = credentials
        .iter()
        .any(|c| matches!(c, Credential::BasicAuth(_)));
    for (credential, used) in credentials.iter().zip(used.iter_mut()) {
        *used = match credential {
            Credential::BasicAuth(b) if !basic => {
                basic = true;
                login.username = text_opt(value(b.username.as_ref()).as_deref());
                login.password = secret_opt(value(b.password.as_ref()).as_deref());
                true
            }
            Credential::Passkey(p) => {
                login.passkeys.extend(passkey(p, created, title, warnings));
                true
            }
            Credential::Totp(t) if login.totp.is_none() => {
                match otp::to_model(t) {
                    Ok(totp) => login.totp = Some(totp.uri),
                    Err(reason) => warnings.push(title, WarningKind::TotpNotImported { reason }),
                }
                true
            }
            Credential::GeneratedPassword(g) if !has_basic && login.password.is_none() => {
                login.password = secret_opt(Some(&g.password));
                true
            }
            _ => false,
        };
    }
    login
}

fn passkey(
    p: &PasskeyCredential,
    created: Timestamp,
    title: &str,
    warnings: &mut Warnings,
) -> Option<Passkey> {
    if p.rp_id.is_empty()
        || p.credential_id.as_ref().is_empty()
        || !(key::is_p256(p.key.as_ref()) || key::is_ed25519(p.key.as_ref()))
    {
        warnings.push(title, WarningKind::PasskeyUnsupported);
        return None;
    }
    if p.fido2_extensions.as_ref().is_some_and(has_extension_data) {
        warnings.push(title, WarningKind::PasskeyExtensionsNotImported);
    }
    Some(Passkey {
        rp_id: p.rp_id.clone(),
        user_handle: p.user_handle.as_ref().to_vec(),
        user_name: p.username.clone(),
        user_display_name: text_opt(Some(&p.user_display_name)),
        credential_id: p.credential_id.as_ref().to_vec(),
        private_key: SecretBytes::from(p.key.as_ref().to_vec()),
        // CXF: importers set 0.
        sign_count: 0,
        created,
        discoverable: true,
    })
}

fn has_extension_data(e: &Fido2Extensions) -> bool {
    e.hmac_credentials.is_some() || e.cred_blob.is_some() || e.large_blob.is_some()
}

/// Scope (URLs) and credentials of a login. Logins without passkeys always get a `basic-auth`
/// so they come back as logins.
pub(super) fn to_cxf(
    l: &Login,
    title: &str,
    warnings: &mut Warnings,
) -> (Option<CredentialScope>, Vec<Credential>) {
    let scope = scope_to_cxf(l, title, warnings);
    if !l.password_history.is_empty() {
        warnings.push(title, WarningKind::PasswordHistoryNotExported);
    }
    let mut out = Vec::new();
    if l.passkeys.is_empty() || l.username.is_some() || l.password.is_some() {
        out.push(Credential::BasicAuth(Box::new(BasicAuthCredential {
            username: field::<EditableFieldString>(l.username.as_deref()),
            password: field::<EditableFieldConcealedString>(
                l.password.as_ref().map(SecretText::expose),
            ),
        })));
    }
    if let Some(uri) = &l.totp {
        out.push(totp(uri, title, warnings));
    }
    out.extend(passkeys_to_cxf(l, title, warnings));
    (scope, out)
}

pub(super) fn scope_to_cxf(
    l: &Login,
    title: &str,
    warnings: &mut Warnings,
) -> Option<CredentialScope> {
    // `androidapp://<package>` URLs are Android app scopes; CXF has no match rules for web
    // URLs (read back as `domain`).
    let (apps, web): (Vec<_>, Vec<_>) = l.urls.iter().partition(|u| {
        u.url
            .trim()
            .to_ascii_lowercase()
            .starts_with("androidapp://")
    });
    let scope = (!l.urls.is_empty()).then(|| CredentialScope {
        urls: web.iter().map(|u| u.url.clone()).collect(),
        android_apps: apps
            .iter()
            .map(|u| AndroidAppIdCredential {
                bundle_id: u.url.trim()["androidapp://".len()..].to_owned(),
                certificate: None,
                name: None,
            })
            .collect(),
    });
    if web.iter().any(|u| u.rule != UrlRule::Domain) {
        warnings.push(title, WarningKind::UrlRulesNotExported);
    }
    scope
}

pub(super) fn username_to_cxf(l: &Login) -> Option<Credential> {
    field::<EditableFieldString>(l.username.as_deref()).map(|username| {
        Credential::BasicAuth(Box::new(BasicAuthCredential {
            username: Some(username),
            password: None,
        }))
    })
}

pub(super) fn passkeys_to_cxf(l: &Login, title: &str, warnings: &mut Warnings) -> Vec<Credential> {
    l.passkeys
        .iter()
        .filter_map(|p| passkey_to_cxf(p, title, warnings))
        .collect()
}

/// `None` with a warning when the passkey has signed: CXF importers reset the counter to 0.
fn passkey_to_cxf(p: &Passkey, title: &str, warnings: &mut Warnings) -> Option<Credential> {
    if p.sign_count > 0 {
        warnings.push(
            title,
            WarningKind::PasskeyCounterNotExported {
                rp_id: p.rp_id.clone(),
            },
        );
        return None;
    }
    Some(Credential::Passkey(Box::new(PasskeyCredential {
        credential_id: B64Url::from(p.credential_id.as_slice()),
        rp_id: p.rp_id.clone(),
        username: p.user_name.clone(),
        user_display_name: p.user_display_name.clone().unwrap_or_default(),
        user_handle: B64Url::from(p.user_handle.as_slice()),
        key: B64Url::from(p.private_key.expose()),
        fido2_extensions: None,
    })))
}

/// `totp` credential, or a concealed `TOTP` custom field with a warning when CXF cannot hold it.
pub(super) fn totp(uri: &SecretText, title: &str, warnings: &mut Warnings) -> Credential {
    otp::to_cxf(uri).map_or_else(
        |reason| {
            warnings.push(title, WarningKind::TotpExportedAsCustomField { reason });
            custom_credential(None, vec![concealed("TOTP", uri.expose())])
        },
        |t| Credential::Totp(Box::new(t)),
    )
}
