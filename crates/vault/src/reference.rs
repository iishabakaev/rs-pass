//! Bounded, exact lookup of stored values for local dev-secret references.

use rs_pass_model::{ItemId, Reference, stored_scalar};
use zeroize::Zeroizing;

use crate::{Error, Result, Scope, Vault};

impl Vault {
    /// Read a stored scalar from this local vault, without syncing or fuzzy matching.
    ///
    /// Accepts `rs-pass://<full vault UUID or ->/<item UUID or exact title>/<field>`.
    /// Fields are exact scalar keys, `notes`, a note's `body`, `custom:<UUID>`,
    /// `custom-label:<exact nonempty label>` (unique across all custom fields),
    /// or a list entry such as `urls[0]` or `hosts[0]` (zero-based decimal index).
    /// Returns `None` for malformed, missing, ambiguous, trashed, foreign-vault or
    /// one-time-code references, bare lists, or a value larger than `max_bytes`.
    /// Empty stored strings are valid. Values are not resolved recursively.
    ///
    /// # Errors
    /// Storage or item-integrity errors; unresolved references carry no input in errors.
    pub fn read_reference(
        &self,
        text: &str,
        max_bytes: usize,
    ) -> Result<Option<Zeroizing<String>>> {
        let Some(reference) = Reference::parse(text) else {
            return Ok(None);
        };
        if reference.vault != "-" && reference.vault.parse().ok() != Some(self.id()) {
            return Ok(None);
        }
        self.read_scalar(&reference.item, &reference.field, max_bytes)
    }

    /// Resolve literal item and field names with the matching and size rules of
    /// [`Self::read_reference`]. Slashes and percent signs are ordinary characters.
    ///
    /// # Errors
    /// Storage or item-integrity errors.
    pub fn read_scalar(
        &self,
        item: &str,
        field: &str,
        max_bytes: usize,
    ) -> Result<Option<Zeroizing<String>>> {
        if item.is_empty() || field.is_empty() {
            return Ok(None);
        }
        let id = if let Ok(id) = item.parse::<ItemId>() {
            id
        } else {
            let mut matches = self.tiers(Scope::Active).filter(|row| row.title == item);
            match (matches.next(), matches.next()) {
                (Some(row), None) => row.id,
                _ => return Ok(None),
            }
        };
        let item = match self.get(id) {
            Ok(item) if item.deleted_at.is_none() => item,
            Ok(_) | Err(Error::NotFound(_)) => return Ok(None),
            Err(error) => return Err(error),
        };
        Ok(stored_scalar(&item, field)
            .filter(|value| value.len() <= max_bytes)
            .map(|value| Zeroizing::new(value.to_owned())))
    }
}

#[cfg(test)]
mod tests {
    use rs_pass_model::{CustomField, CustomKind, Item, ItemKind, Note, SecretText, Timestamp};
    use secrecy::SecretString;

    use super::*;

    #[test]
    fn custom_label_reads_legacy_fields_without_assigning_ids() -> Result<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut vault, _) = Vault::create_for_tests(
            &dir.path().join("vault.rspass"),
            &SecretString::from("test-password"),
        )?;
        let id = ItemId::new_random();
        // Write the stored form of a pre-ID record; `put` would assign a fresh ID.
        vault.write(Item {
            id,
            vault_id: vault.id(),
            title: "Legacy".into(),
            tags: Vec::new(),
            favorite: false,
            notes: None,
            custom: vec![CustomField {
                label: "Legacy/Token]".into(),
                kind: CustomKind::Hidden,
                value: SecretText::from("legacy-secret".to_owned()),
                section: None,
                id: None,
            }],
            created: Timestamp(1),
            modified: Timestamp(1),
            deleted_at: None,
            attachments: rs_pass_model::Attachments::default(),
            kind: ItemKind::Note(Note {
                body: SecretText::from(String::new()),
            }),
        })?;
        let value =
            vault.read_reference("rs-pass://-/Legacy/custom-label:Legacy%2FToken%5D", 64)?;
        assert_eq!(value.as_deref().map(String::as_str), Some("legacy-secret"));
        let stored = vault.get(id)?;
        assert!(stored.custom.iter().all(|field| field.id.is_none()));
        assert!(
            vault
                .read_reference("rs-pass://-/Legacy/custom:0", 64)?
                .is_none()
        );
        Ok(())
    }
}
