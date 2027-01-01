//! Bulk import and export of items (`docs/product/import-export.md`).

use std::collections::HashMap;

use rs_pass_model::{IndexTier, Item, ItemId};

use crate::record::SignedRecord;
use crate::{Error, Result, Scope, Vault};

/// Outcome of [`Vault::import`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ImportReport {
    pub added: usize,
    /// Of `added`, how many arrived in trash (e.g. `KeePass` recycle bin).
    pub trashed: usize,
    /// Passkeys of skipped duplicates added to the logins they duplicate
    /// ([`Vault::import_new`]; 0 for [`Vault::import`]).
    pub passkeys_added: usize,
}

impl Vault {
    /// Add `items` as new items in one transaction: all or none. Each gets a fresh id and this
    /// vault's id; `created`, `modified` and trash state come from the source.
    ///
    /// # Errors
    /// As [`Self::check_writable`] for nonempty imports, or storage or crypto errors.
    pub fn import(&mut self, items: Vec<Item>) -> Result<ImportReport> {
        if items.is_empty() {
            return Ok(ImportReport::default());
        }
        let mut report = ImportReport::default();
        let tiers = self.batch(|vault| {
            vault.check_writable()?;
            let mut tiers = Vec::with_capacity(items.len());
            for mut item in items {
                report.trashed += usize::from(item.deleted_at.is_some());
                item.id = ItemId::new_random();
                item.vault_id = vault.author.vault;
                let hlc = vault.tick();
                tiers.push(item.index_tier());
                let state = rs_pass_sync_proto::ItemState::new(item, vault.stamp(hlc));
                let signed = SignedRecord::seal(&vault.keys, vault.author, hlc, &state)?;
                vault.store.insert(&signed)?;
                report.added += 1;
            }
            Ok(tiers)
        })?;
        for tier in tiers {
            self.index.insert(tier);
        }
        tracing::debug!(vault = %self.author.vault, added = report.added, "imported");
        Ok(report)
    }

    /// All items outside trash, decrypted, sorted by title ([`Self::items`]).
    pub fn export(&self) -> impl Iterator<Item = Result<Item>> + use<> {
        let (items, error) = match self.items(Scope::Active) {
            Ok(items) => (items, None),
            Err(e) => (Vec::new(), Some(e)),
        };
        error.map(Err).into_iter().chain(items.into_iter().map(Ok))
    }

    /// Items in `scope`, decrypted, sorted as [`Self::list`]: one query for the latest
    /// records, one batch signature check, decryption on several threads.
    ///
    /// # Errors
    /// [`Error::Integrity`] on tampering; storage or crypto errors.
    pub fn items(&self, scope: Scope) -> Result<Vec<Item>> {
        self.items_matching(scope, |_| true)
    }

    /// Active logins with passkeys for credential exchange. If `id` is set,
    /// open the secret tier of at most that item.
    ///
    /// # Errors
    /// As for [`Self::items`].
    pub fn active_passkey_items(&self, id: Option<ItemId>) -> Result<Vec<Item>> {
        self.items_matching(Scope::Active, |tier| {
            !tier.passkeys.is_empty() && id.is_none_or(|id| id == tier.id)
        })
    }

    fn items_matching(&self, scope: Scope, keep: impl Fn(&IndexTier) -> bool) -> Result<Vec<Item>> {
        let (index, mut latest) = self.snapshot()?;
        let order: HashMap<ItemId, usize> = index
            .tiers(scope)
            .filter(|t| keep(t))
            .enumerate()
            .map(|(i, tier)| (tier.id, i))
            .collect();
        latest.retain(|s| order.contains_key(&s.record.id));
        latest.sort_by_key(|s| order.get(&s.record.id).copied());
        let keys = &self.keys;
        let parts = crate::parallel::chunks(&latest, |chunk| {
            chunk
                .iter()
                .map(|s| {
                    let id = s.record.id;
                    s.open_item(keys, index.get(id).ok_or(Error::NotFound(id))?)
                })
                .collect::<Result<Vec<_>>>()
        })?;
        Ok(parts.into_iter().flatten().collect())
    }
}
