//! Passports, driver licenses and other identity documents.
use credential_exchange_format::{
    Credential, DriversLicenseCredential, EditableFieldDate, EditableFieldString,
    EditableFieldValue, IdentityDocumentCredential, PassportCredential,
};
use rs_pass_model::{CustomField, CustomKind, IdDocument, SecretText};

use super::fields::{
    field, flatten_except, from_custom, has_marker, labelled, marked_section, parsed, value,
};

const MARKER: &str = "dev.rs-pass.id-document";
const TYPE: &str = "Document type";
const ISSUED: &str = "Issue date";
const EXPIRES: &str = "Expiry date";

pub(super) fn is_document(c: &Credential) -> bool {
    matches!(
        c,
        Credential::Passport(_) | Credential::DriversLicense(_) | Credential::IdentityDocument(_)
    )
}

pub(super) fn is_number(c: &Credential, key: &str) -> bool {
    is_document(c)
        && matches!(
            key,
            "passportNumber"
                | "licenseNumber"
                | "documentNumber"
                | "identificationNumber"
                | "nationalIdentificationNumber"
        )
}

pub(super) fn from_cxf(
    credentials: &[Credential],
    used: &mut [bool],
    extra: &mut Vec<CustomField>,
) -> Option<IdDocument> {
    let (c, consumed) = credentials
        .iter()
        .zip(&mut *used)
        .find(|(c, _)| is_document(c))?;
    let (kind, number_key, number, authority, issued, expires) = match c {
        Credential::Passport(p) => (
            Some("passport"),
            "passportNumber",
            &p.passport_number,
            &p.issuing_authority,
            &p.issue_date,
            &p.expiry_date,
        ),
        Credential::DriversLicense(l) => (
            Some("driver_license"),
            "licenseNumber",
            &l.license_number,
            &l.issuing_authority,
            &l.issue_date,
            &l.expiry_date,
        ),
        Credential::IdentityDocument(i) => {
            let (key, number) = if i.document_number.is_some() {
                ("documentNumber", &i.document_number)
            } else {
                ("identificationNumber", &i.identification_number)
            };
            (
                None,
                key,
                number,
                &i.issuing_authority,
                &i.issue_date,
                &i.expiry_date,
            )
        }
        _ => return None,
    };
    *consumed = true;
    let mut document = IdDocument {
        kind: kind.map(str::to_owned),
        number: value(number.as_ref()).map(SecretText::from),
        issuer: authority
            .as_ref()
            .and_then(|f| f.value.as_expected().ok())
            .map(|v| v.0.clone()),
        issued: issued
            .as_ref()
            .and_then(|f| f.value.as_expected().ok())
            .map(|v| v.0.to_string()),
        expires: expires
            .as_ref()
            .and_then(|f| f.value.as_expected().ok())
            .map(|v| v.0.to_string()),
    };
    let mut mapped = vec![number_key];
    for (key, v) in [
        ("issuingAuthority", &document.issuer),
        ("issueDate", &document.issued),
        ("expiryDate", &document.expires),
    ] {
        if v.is_some() {
            mapped.push(key);
        }
    }
    extra.extend(flatten_except(c, &mapped));
    for (c, used) in credentials.iter().zip(used) {
        if let Credential::CustomFields(section) = c
            && has_marker(section, MARKER)
        {
            for f in from_custom(section) {
                let slot = match f.label.as_str() {
                    TYPE => Some(&mut document.kind),
                    ISSUED => Some(&mut document.issued),
                    EXPIRES => Some(&mut document.expires),
                    _ => None,
                };
                if let Some(slot) = slot
                    && slot.is_none()
                    && f.kind == CustomKind::Text
                {
                    *slot = Some(f.value.expose().to_owned());
                } else {
                    extra.push(f);
                }
            }
            *used = true;
        }
    }
    Some(document)
}

pub(super) fn to_cxf(doc: &IdDocument) -> Vec<Credential> {
    let number = field(doc.number.as_ref().map(SecretText::expose));
    let issuing_authority = field(doc.issuer.as_deref());
    let issue_date = parsed::<EditableFieldDate>("date", doc.issued.as_deref());
    let expiry_date = parsed::<EditableFieldDate>("date", doc.expires.as_deref());
    let mut extras = Vec::new();
    for (label, raw, typed) in [
        (ISSUED, &doc.issued, &issue_date),
        (EXPIRES, &doc.expires, &expiry_date),
    ] {
        if let Some(raw) = raw
            && typed.is_none()
        {
            extras.push(EditableFieldValue::String(labelled(
                EditableFieldString(raw.clone()),
                label,
            )));
        }
    }
    let credential = match doc.kind.as_deref() {
        Some("passport") => Credential::Passport(Box::new(PassportCredential {
            passport_number: number,
            issuing_authority,
            issue_date,
            expiry_date,
            ..Default::default()
        })),
        Some("driver_license") => Credential::DriversLicense(Box::new(DriversLicenseCredential {
            license_number: number,
            issuing_authority,
            issue_date,
            expiry_date,
            ..Default::default()
        })),
        kind => {
            if let Some(kind) = kind {
                extras.push(EditableFieldValue::String(labelled(
                    EditableFieldString(kind.to_owned()),
                    TYPE,
                )));
            }
            Credential::IdentityDocument(Box::new(IdentityDocumentCredential {
                document_number: number,
                issuing_authority,
                issue_date,
                expiry_date,
                ..Default::default()
            }))
        }
    };
    let mut out = vec![credential];
    if !extras.is_empty() {
        out.push(marked_section("Identity document", MARKER, extras));
    }
    out
}
