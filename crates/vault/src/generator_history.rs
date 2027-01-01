//! Generated passwords the user actually used (copied or put into an item), newest first,
//! for "what was that password?" (`docs/product/features.md` § Generator). Device-local,
//! never synced: one blob sealed under the local key (`local_put`), so encrypted at rest and
//! readable only while unlocked.

use minicbor::{CborLen, Decode, Encode};
use rs_pass_model::{ItemId, SecretText, Timestamp};
use rusqlite::{Transaction, TransactionBehavior};
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use crate::{Error, Result, Vault};

const NAME: &str = "generator.history";

/// Entries kept; older ones fall off.
pub const GENERATOR_HISTORY_MAX: usize = 50;

/// One remembered value.
#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub struct GeneratedEntry {
    #[n(0)]
    pub value: SecretText,
    #[n(1)]
    pub at: Timestamp,
}

// Field 2 is absent in older local blobs. Keep the public value/time view unchanged.
#[derive(Encode, Decode, CborLen)]
#[cbor(map)]
struct StoredEntry {
    #[n(0)]
    value: SecretText,
    #[n(1)]
    at: Timestamp,
    #[n(2)]
    id: Option<ItemId>,
}

impl Vault {
    /// Remembered generated values, newest first.
    ///
    /// # Errors
    /// Storage and crypto errors; [`Error::Format`] for an unreadable blob.
    pub fn generator_history(&self) -> Result<Vec<GeneratedEntry>> {
        self.read_history()
    }

    fn read_history<T: for<'a> Decode<'a, ()>>(&self) -> Result<Vec<T>> {
        let Some(bytes) = self.local_get(NAME)?.map(Zeroizing::new) else {
            return Ok(Vec::new());
        };
        minicbor::decode(&bytes).map_err(|_| Error::Format)
    }

    /// Stable, device-local identities for selecting a remembered value across list changes.
    ///
    /// # Errors
    /// As [`Self::generator_history`], including storage errors assigning ids to older entries.
    pub fn generator_history_with_ids(&self) -> Result<Vec<(ItemId, GeneratedEntry)>> {
        let mut entries = self.read_history::<StoredEntry>()?;
        if entries.iter().any(|e| e.id.is_none()) {
            // Re-read under the writer lock so migration cannot restore a cleared list.
            let tx = Transaction::new_unchecked(self.store.conn(), TransactionBehavior::Immediate)?;
            entries = self.read_history()?;
            if entries.iter().any(|e| e.id.is_none()) {
                self.write_history(&mut entries)?;
            }
            tx.commit()?;
        }
        entries
            .into_iter()
            .map(|StoredEntry { id, value, at }| {
                Ok((id.ok_or(Error::Format)?, GeneratedEntry { value, at }))
            })
            .collect()
    }

    /// Resolve a selection from [`Self::generator_history_with_ids`] in the current list.
    ///
    /// # Errors
    /// [`Error::NotFound`] after clear or eviction, [`Error::Format`] for an ambiguous id,
    /// or the errors of [`Self::generator_history`].
    pub fn generated_value(&self, id: ItemId) -> Result<SecretText> {
        let mut matches = self
            .read_history::<StoredEntry>()?
            .into_iter()
            .filter(|e| e.id == Some(id));
        let selected = matches.next().ok_or(Error::NotFound(id))?;
        if matches.next().is_some() {
            return Err(Error::Format);
        }
        Ok(selected.value)
    }

    fn write_history(&self, entries: &mut [StoredEntry]) -> Result<()> {
        for entry in entries.iter_mut() {
            entry.id.get_or_insert_with(ItemId::new_random);
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(minicbor::len(&*entries)));
        minicbor::encode(&*entries, &mut *bytes).map_err(|_| Error::Format)?;
        self.store_local(NAME, &bytes)
    }

    /// Remember `value` (moved to the front if already there); keeps the newest
    /// [`GENERATOR_HISTORY_MAX`].
    ///
    /// # Errors
    /// As [`Self::generator_history`].
    pub fn remember_generated(&mut self, value: &SecretString) -> Result<()> {
        if value.expose_secret().is_empty() {
            return Ok(());
        }
        let tx = Transaction::new_unchecked(self.store.conn(), TransactionBehavior::Immediate)?;
        let mut entries = self.read_history::<StoredEntry>()?;
        let same = |e: &StoredEntry| e.value.expose() == value.expose_secret();
        let id = entries.iter().find(|e| same(e)).and_then(|e| e.id);
        entries.retain(|e| !same(e));
        entries.insert(
            0,
            StoredEntry {
                id,
                value: SecretText::new(value.clone()),
                at: crate::session::now(),
            },
        );
        entries.truncate(GENERATOR_HISTORY_MAX);
        self.write_history(&mut entries)?;
        tx.commit()?;
        Ok(())
    }

    /// Forget every remembered value.
    ///
    /// # Errors
    /// Storage errors.
    pub fn clear_generator_history(&mut self) -> Result<()> {
        self.local_remove(NAME)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_rows_with_equal_times_keep_distinct_ids_across_writes_and_reopen() -> Result<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("history.rspass");
        let password = SecretString::from("fixture");
        let (mut vault, kit) = Vault::create_for_tests(&path, &password)?;
        let legacy = ["first", "other"].map(|value| GeneratedEntry {
            at: Timestamp(42),
            value: SecretText::from(value.to_owned()),
        });
        let bytes = Zeroizing::new(minicbor::to_vec(legacy).expect("legacy blob"));
        vault.local_put(NAME, &bytes)?;
        let rows = vault.generator_history_with_ids()?;
        let selected = rows[0].0;
        assert_ne!(selected, rows[1].0);
        assert_eq!(rows[0].1.at, rows[1].1.at);
        assert_eq!(vault.generator_history()?[1].value.expose(), "other");

        let mut writer = Vault::unlock(&path, &password, &kit.secret_key)?;
        writer.remember_generated(&SecretString::from("newer"))?;
        assert_eq!(vault.generator_history_with_ids()?[1].0, selected);
        assert_eq!(vault.generated_value(selected)?.expose(), "first");
        writer.remember_generated(&SecretString::from("first"))?;
        assert_eq!(vault.generator_history_with_ids()?[0].0, selected);
        writer.clear_generator_history()?;
        writer.remember_generated(&SecretString::from("first"))?;
        assert!(matches!(
            vault.generated_value(selected),
            Err(Error::NotFound(_))
        ));
        Ok(())
    }
}
