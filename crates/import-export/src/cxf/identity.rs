//! Identities: `person-name` and `address` credentials. Email, company and birth date have no
//! CXF home and travel in a `custom-fields` credential labelled [`SECTION`].

use credential_exchange_format::{
    AddressCredential, Credential, EditableFieldCountryCode, EditableFieldDate, EditableFieldEmail,
    EditableFieldString, EditableFieldSubdivisionCode, EditableFieldValue, PersonNameCredential,
};
use rs_pass_model::{Address, CustomField, CustomKind, Identity};

use super::fields::{custom_credential, field, from_custom, parsed, value};
use crate::draft::{custom, text_opt};

pub(super) const SECTION: &str = "Identity";
const EMAIL: &str = "Email";
const COMPANY: &str = "Company";
const BIRTH_DATE: &str = "Birth date";

pub(super) fn is_extras(c: &Credential) -> bool {
    matches!(c, Credential::CustomFields(f) if f.label.as_deref() == Some(SECTION))
}

/// First `person-name`, first `address` and every [`SECTION`] credential. Name parts the
/// model lacks and unknown [`SECTION`] fields go to `extra`.
pub(super) fn from_cxf(
    credentials: &[Credential],
    used: &mut [bool],
    extra: &mut Vec<CustomField>,
) -> Identity {
    let mut identity = Identity::default();
    let (mut name, mut address) = (false, false);
    for (credential, used) in credentials.iter().zip(used.iter_mut()) {
        *used = match credential {
            Credential::PersonName(p) if !name => {
                name = true;
                person(&mut identity, p, extra);
                true
            }
            Credential::Address(a) if !address => {
                address = true;
                identity.phone = text(value(a.tel.as_ref()));
                identity.address = Some(Address {
                    street: text(value(a.street_address.as_ref())),
                    city: text(value(a.city.as_ref())),
                    region: text(value(a.territory.as_ref())),
                    postal_code: text(value(a.postal_code.as_ref())),
                    country: text(value(a.country.as_ref())),
                });
                true
            }
            Credential::CustomFields(f) if is_extras(credential) => {
                for field in from_custom(f) {
                    let slot = match field.label.as_str() {
                        EMAIL => &mut identity.email,
                        COMPANY => &mut identity.company,
                        BIRTH_DATE => &mut identity.birth_date,
                        _ => {
                            extra.push(field);
                            continue;
                        }
                    };
                    match slot {
                        None => *slot = text_opt(Some(field.value.expose())),
                        Some(_) => extra.push(field),
                    }
                }
                true
            }
            _ => false,
        };
    }
    identity
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "takes `value()` output directly"
)]
fn text(v: Option<String>) -> Option<String> {
    text_opt(v.as_deref())
}

fn person(identity: &mut Identity, p: &PersonNameCredential, extra: &mut Vec<CustomField>) {
    identity.title = text(value(p.title.as_ref()));
    identity.first_name = text(value(p.given.as_ref()));
    identity.middle_name = text(value(p.given2.as_ref()));
    identity.last_name = text(value(p.surname.as_ref()));
    let rest = [
        ("Informal given name", &p.given_informal),
        ("Surname prefix", &p.surname_prefix),
        ("Second surname", &p.surname2),
        ("Credentials", &p.credentials),
        ("Generation", &p.generation),
    ];
    for (label, f) in rest {
        if let Some(v) = text(value(f.as_ref())) {
            extra.push(custom(label, CustomKind::Text, &v));
        }
    }
}

pub(super) fn to_cxf(i: &Identity) -> Vec<Credential> {
    let mut out = Vec::new();
    let s = |v: &Option<String>| field::<EditableFieldString>(v.as_deref());
    if i.title.is_some()
        || i.first_name.is_some()
        || i.middle_name.is_some()
        || i.last_name.is_some()
    {
        out.push(Credential::PersonName(Box::new(PersonNameCredential {
            title: s(&i.title),
            given: s(&i.first_name),
            given2: s(&i.middle_name),
            surname: s(&i.last_name),
            ..PersonNameCredential::default()
        })));
    }
    if i.address.is_some() || i.phone.is_some() {
        let a = i.address.clone().unwrap_or_default();
        out.push(Credential::Address(Box::new(AddressCredential {
            street_address: s(&a.street),
            postal_code: s(&a.postal_code),
            city: s(&a.city),
            territory: field::<EditableFieldSubdivisionCode>(a.region.as_deref()),
            country: field::<EditableFieldCountryCode>(a.country.as_deref()),
            tel: s(&i.phone),
        })));
    }
    let mut extras = Vec::new();
    let mut push =
        |label: &str, v: Option<EditableFieldValue>| extras.extend(v.map(|f| relabel(f, label)));
    push(
        EMAIL,
        field::<EditableFieldEmail>(i.email.as_deref()).map(EditableFieldValue::Email),
    );
    push(COMPANY, s(&i.company).map(EditableFieldValue::String));
    let birth = i.birth_date.as_deref();
    push(
        BIRTH_DATE,
        parsed::<EditableFieldDate>("date", birth)
            .map(EditableFieldValue::Date)
            .or_else(|| field::<EditableFieldString>(birth).map(EditableFieldValue::String)),
    );
    if !extras.is_empty() {
        out.push(custom_credential(Some(SECTION), extras));
    }
    out
}

fn relabel(mut v: EditableFieldValue, label: &str) -> EditableFieldValue {
    let slot = match &mut v {
        EditableFieldValue::Email(f) => &mut f.label,
        EditableFieldValue::String(f) => &mut f.label,
        EditableFieldValue::Date(f) => &mut f.label,
        _ => return v,
    };
    *slot = Some(label.to_owned());
    v
}
