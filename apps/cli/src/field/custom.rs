//! Custom fields from `--custom <label>[:<kind>][=<value>]` and `--remove-custom <label>`.

use rs_pass_model::{CustomField, CustomKind, Item, SecretText};

use super::{find, item_fields, normalize};
use crate::commands::Usage;

const KINDS: [(&str, CustomKind); 7] = [
    ("text", CustomKind::Text),
    ("hidden", CustomKind::Hidden),
    ("url", CustomKind::Url),
    ("email", CustomKind::Email),
    ("phone", CustomKind::Phone),
    ("date", CustomKind::Date),
    ("totp", CustomKind::Totp),
];

/// Hidden and TOTP values are secret: prompted, never flag values.
pub(crate) fn is_secret(kind: CustomKind) -> bool {
    matches!(kind, CustomKind::Hidden | CustomKind::Totp)
}

/// What `--custom` flags did: labels set from the flag (normalized) and labels whose secret
/// value is still to be prompted.
#[derive(Debug, Default)]
pub(crate) struct Applied {
    pub(crate) given: Vec<String>,
    pub(crate) prompt: Vec<String>,
}

/// Adds or changes the custom fields `specs` name. An existing label (case-insensitive) keeps
/// its kind unless one is given.
///
/// # Errors
/// Usage: a label of a built-in field, a secret value on the command line, a plain one missing.
pub(crate) fn apply(item: &mut Item, specs: &[String]) -> anyhow::Result<Applied> {
    let mut applied = Applied::default();
    for spec in specs {
        let (head, value) = match spec.split_once('=') {
            Some((head, value)) => (head, Some(value)),
            None => (spec.as_str(), None),
        };
        let (label, kind) = split_kind(head);
        let label = label.trim();
        if label.is_empty() {
            return Err(Usage("--custom expects LABEL[:KIND][=VALUE]".into()).into());
        }
        let key = normalize(label);
        let builtin = find(&item_fields(item), label).is_some()
            && !item.custom.iter().any(|c| normalize(&c.label) == key);
        if builtin {
            return Err(Usage(format!("{label:?} is a built-in field; use --set")).into());
        }
        let existing = item.custom.iter().position(|c| normalize(&c.label) == key);
        let kind = kind
            .or_else(|| existing.and_then(|i| item.custom.get(i)).map(|c| c.kind))
            .unwrap_or(CustomKind::Text);
        match (is_secret(kind), value) {
            // The value is not echoed: it is a secret.
            (true, Some(_)) => {
                return Err(Usage(format!(
                    "custom field {label:?} is secret; leave out =VALUE, it is prompted (or read \
                     with --password-stdin)"
                ))
                .into());
            }
            (false, None) => {
                return Err(Usage(format!("--custom {label:?} needs =VALUE")).into());
            }
            (true, None) => applied.prompt.push(label.to_owned()),
            (false, Some(_)) => applied.given.push(key),
        }
        match existing.and_then(|i| item.custom.get_mut(i)) {
            Some(field) => {
                field.kind = kind;
                // A secret value to prompt keeps the stored one until answered.
                if let Some(value) = value {
                    field.value = SecretText::from(value.to_owned());
                }
            }
            None => item.custom.push(CustomField {
                label: label.to_owned(),
                kind,
                value: SecretText::from(value.unwrap_or_default().to_owned()),
                section: None,
                id: None,
            }),
        }
    }
    Ok(applied)
}

/// Removes custom field `label` (case-insensitive).
///
/// # Errors
/// No custom field has that label.
pub(crate) fn remove(item: &mut Item, label: &str) -> anyhow::Result<()> {
    let key = normalize(label);
    let before = item.custom.len();
    item.custom.retain(|c| normalize(&c.label) != key);
    anyhow::ensure!(item.custom.len() < before, "no custom field {label:?}");
    Ok(())
}

/// `Label:hidden` → (`Label`, hidden); a suffix that names no kind is part of the label.
fn split_kind(head: &str) -> (&str, Option<CustomKind>) {
    head.rsplit_once(':')
        .and_then(|(label, name)| {
            let name = name.trim().to_ascii_lowercase();
            KINDS
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, kind)| (label, Some(*kind)))
        })
        .unwrap_or((head, None))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kind_suffix_is_optional_and_only_a_known_kind() {
        assert_eq!(
            split_kind("Recovery code:hidden"),
            ("Recovery code", Some(CustomKind::Hidden))
        );
        assert_eq!(split_kind("PIN:TOTP"), ("PIN", Some(CustomKind::Totp)));
        assert_eq!(split_kind("Server"), ("Server", None));
        assert_eq!(split_kind("a:b"), ("a:b", None));
    }
}
