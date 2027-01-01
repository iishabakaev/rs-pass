//! CXF has a single API key. Supplementary fields travel with a marker so user-defined
//! sections with the same labels stay custom fields.
use credential_exchange_format::{
    ApiKeyCredential, Credential, EditableFieldDate, EditableFieldString, EditableFieldValue,
};
use rs_pass_model::{ApiCredential, CustomField, CustomKind, SecretText};

use super::fields::{
    concealed, field, flatten_except, from_custom, has_marker, labelled, marked_section, parsed,
    value,
};

const EXTENSION: &str = "dev.rs-pass.api-credential";
const SECRET: &str = "API secret";
const EXPIRY: &str = "Expiry date";

pub(super) fn from_cxf(
    credentials: &[Credential],
    used: &mut [bool],
    extra: &mut Vec<CustomField>,
) -> ApiCredential {
    let mut api = ApiCredential::default();
    for (c, used) in credentials.iter().zip(&mut *used) {
        if let Credential::ApiKey(k) = c {
            api.key = value(k.key.as_ref()).map(SecretText::from);
            api.host = k
                .url
                .as_ref()
                .and_then(|f| f.value.as_expected().ok())
                .map(|v| v.0.clone());
            api.expires = k
                .expiry_date
                .as_ref()
                .and_then(|f| f.value.as_expected().ok())
                .map(|v| v.0.to_string());
            let mut mapped = vec!["key"];
            if api.host.is_some() {
                mapped.push("url");
            }
            if api.expires.is_some() {
                mapped.push("expiryDate");
            }
            extra.extend(flatten_except(c, &mapped));
            *used = true;
            break;
        }
    }
    for (c, used) in credentials.iter().zip(used) {
        if let Credential::CustomFields(section) = c
            && has_marker(section, EXTENSION)
        {
            for f in from_custom(section) {
                match (f.label.as_str(), f.kind) {
                    (SECRET, CustomKind::Hidden) if api.secret.is_none() => {
                        api.secret = Some(f.value);
                    }
                    (EXPIRY, CustomKind::Text) if api.expires.is_none() => {
                        api.expires = Some(f.value.expose().to_owned());
                    }
                    _ => extra.push(f),
                }
            }
            *used = true;
        }
    }
    api
}

pub(super) fn to_cxf(api: &ApiCredential) -> Vec<Credential> {
    let expiry_date = parsed::<EditableFieldDate>("date", api.expires.as_deref());
    let mut fields = Vec::new();
    if let Some(secret) = &api.secret {
        fields.push(concealed(SECRET, secret.expose()));
    }
    if expiry_date.is_none()
        && let Some(expires) = &api.expires
    {
        fields.push(EditableFieldValue::String(labelled(
            EditableFieldString(expires.clone()),
            EXPIRY,
        )));
    }
    let mut credentials = vec![Credential::ApiKey(Box::new(ApiKeyCredential {
        key: field(api.key.as_ref().map(SecretText::expose)),
        url: field(api.host.as_deref()),
        expiry_date,
        ..Default::default()
    }))];
    if !fields.is_empty() {
        credentials.push(marked_section("API credential", EXTENSION, fields));
    }
    credentials
}
