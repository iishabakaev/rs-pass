//! CXF editable fields: values of typed credentials, `custom-fields` credentials, and any
//! credential flattened into custom fields.

use credential_exchange_format::{
    Credential, CustomFieldsCredential, EditableField, EditableFieldConcealedString,
    EditableFieldDate, EditableFieldEmail, EditableFieldString, EditableFieldType,
    EditableFieldValue, Extension,
};
use rs_pass_model::{CustomField, CustomKind};
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};

use crate::WarningKind;
use crate::draft::{Warnings, custom};

/// Field value as text (any field type, unparseable values kept raw); `None` when absent.
pub(super) fn value<T>(field: Option<&EditableField<T>>) -> Option<String>
where
    T: Clone + Into<String>,
{
    field.map(|f| String::from(f.value.clone()))
}

/// String-typed field unless `value` is absent or empty.
pub(super) fn field<T: From<String>>(value: Option<&str>) -> Option<EditableField<T>> {
    value
        .filter(|v| !v.is_empty())
        .map(|v| EditableField::from(T::from(v.to_owned())))
}

/// Field of a parsed type (`date`, `year-month`); `None` unless `value` parses.
pub(super) fn parsed<T>(field_type: &str, value: Option<&str>) -> Option<EditableField<T>>
where
    T: EditableFieldType + DeserializeOwned,
{
    let raw = json!({ "fieldType": field_type, "value": value? });
    let field: EditableField<T> = serde_json::from_value(raw).ok()?;
    field.value.as_expected().is_ok().then_some(field)
}

/// `custom-fields` credentials, one per run of fields with the same section (keeps order).
pub(super) fn to_cxf(
    custom: &[CustomField],
    title: &str,
    warnings: &mut Warnings,
) -> Vec<Credential> {
    let mut sections: Vec<(Option<&str>, Vec<EditableFieldValue>)> = Vec::new();
    let mut downgraded = false;
    for f in custom {
        let section = f.section.as_deref();
        let value = field_value(f, &mut downgraded);
        match sections.last_mut() {
            Some((s, values)) if *s == section => values.push(value),
            _ => sections.push((section, vec![value])),
        }
    }
    if downgraded {
        warnings.push(title, WarningKind::CustomFieldsExportedAsText);
    }
    sections
        .into_iter()
        .map(|(label, fields)| custom_credential(label, fields))
        .collect()
}

pub(super) fn custom_credential(
    label: Option<&str>,
    fields: Vec<EditableFieldValue>,
) -> Credential {
    Credential::CustomFields(Box::new(CustomFieldsCredential {
        id: None,
        label: label.map(str::to_owned),
        fields,
        extensions: Vec::new(),
    }))
}

pub(super) fn marked_section(
    label: &str,
    marker: &str,
    fields: Vec<EditableFieldValue>,
) -> Credential {
    Credential::CustomFields(Box::new(CustomFieldsCredential {
        label: Some(label.into()),
        fields,
        extensions: vec![Extension::Unknown(json!({ "name": marker }))],
        ..Default::default()
    }))
}

pub(super) fn has_marker(section: &CustomFieldsCredential, marker: &str) -> bool {
    section
        .extensions
        .iter()
        .any(|e| matches!(e, Extension::Unknown(v) if v["name"] == marker))
}

/// Concealed field with a label.
pub(super) fn concealed(label: &str, value: &str) -> EditableFieldValue {
    EditableFieldValue::ConcealedString(labelled(
        EditableFieldConcealedString(value.to_owned()),
        label,
    ))
}

pub(super) fn labelled<T>(value: T, label: &str) -> EditableField<T> {
    EditableField {
        label: Some(label.to_owned()),
        ..EditableField::from(value)
    }
}

fn field_value(f: &CustomField, downgraded: &mut bool) -> EditableFieldValue {
    let value = f.value.expose();
    let text =
        || EditableFieldValue::String(labelled(EditableFieldString(value.to_owned()), &f.label));
    match f.kind {
        CustomKind::Text => text(),
        CustomKind::Hidden => concealed(&f.label, value),
        CustomKind::Email => {
            EditableFieldValue::Email(labelled(EditableFieldEmail(value.to_owned()), &f.label))
        }
        CustomKind::Date => {
            parsed::<EditableFieldDate>("date", Some(value)).map_or_else(text, |d| {
                EditableFieldValue::Date(EditableField {
                    label: Some(f.label.clone()),
                    ..d
                })
            })
        }
        CustomKind::Url | CustomKind::Phone => {
            *downgraded = true;
            text()
        }
        CustomKind::Totp => {
            *downgraded = true;
            concealed(&f.label, value)
        }
    }
}

/// Fields of a `custom-fields` credential; its label becomes the section.
pub(super) fn from_custom(c: &CustomFieldsCredential) -> Vec<CustomField> {
    let Ok(Value::Array(fields)) = serde_json::to_value(&c.fields) else {
        return Vec::new();
    };
    fields
        .iter()
        .filter_map(|f| from_json("field", f.as_object()?, c.label.as_deref()))
        .collect()
}

/// Every editable field of `credential` as a custom field in a section named after its type.
pub(super) fn flatten(credential: &Credential) -> Vec<CustomField> {
    flatten_except(credential, &[])
}

pub(super) fn flatten_except(credential: &Credential, used: &[&str]) -> Vec<CustomField> {
    let Ok(Value::Object(map)) = serde_json::to_value(credential) else {
        return Vec::new();
    };
    let section = map.get("type").and_then(Value::as_str).map(type_label);
    map.iter()
        .filter(|(key, _)| !used.contains(&key.as_str()))
        .filter_map(|(key, v)| {
            let mut f = from_json(key, v.as_object()?, section.as_deref())?;
            if super::document::is_number(credential, key) {
                f.kind = CustomKind::Hidden;
            }
            Some(f)
        })
        .collect()
}

/// `credit-card` → `Credit card`.
pub(super) fn type_label(ty: &str) -> String {
    let mut out = ty.replace('-', " ");
    if let Some(first) = out.get_mut(..1) {
        first.make_ascii_uppercase();
    }
    out
}

fn from_json(key: &str, field: &Map<String, Value>, section: Option<&str>) -> Option<CustomField> {
    let value = field.get("value")?.as_str()?;
    let kind = match field.get("fieldType").and_then(Value::as_str) {
        Some("concealed-string") => CustomKind::Hidden,
        Some("email") => CustomKind::Email,
        Some("date") => CustomKind::Date,
        _ => CustomKind::Text,
    };
    let label = field
        .get("label")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map_or_else(|| humanize(key), str::to_owned);
    let mut out = custom(&label, kind, value);
    out.section = section.map(str::to_owned);
    Some(out)
}

/// `streetAddress` → `Street address`.
fn humanize(key: &str) -> String {
    let mut out = String::with_capacity(key.len() + 4);
    for (i, c) in key.chars().enumerate() {
        if i == 0 {
            out.push(c.to_ascii_uppercase());
        } else if c.is_ascii_uppercase() {
            out.push(' ');
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_from_keys_and_types() {
        assert_eq!(humanize("streetAddress"), "Street address");
        assert_eq!(type_label("drivers-license"), "Drivers license");
    }
}
