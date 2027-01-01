//! Content-identical items (`docs/product/import-export.md` § Identical items): found by an
//! import and by "Duplicate items" (`docs/product/health.md` § Duplicate items), which keeps
//! one item of each group and moves the others to trash.

use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};

use rs_pass_model::{Item, ItemId, ItemKind, ItemType, Timestamp, VaultId};
use zeroize::Zeroizing;

use crate::{Result, Scope, Vault};

/// What two identical items share: type, title and every field and secret value, as the
/// secret-tier CBOR of the item with the ignored fields blanked ([`content`]). Plaintext in
/// memory only, zeroized on drop; never stored, logged or hashed outside a `HashMap`.
pub(crate) struct Content(Zeroizing<Vec<u8>>);

impl PartialEq for Content {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_slice() == other.0.as_slice()
    }
}

impl Eq for Content {}

impl Hash for Content {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.as_slice().hash(state);
    }
}

impl std::fmt::Debug for Content {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Content([REDACTED])")
    }
}

/// [`Content`] of `item`. Ignored: ids (item, vault, custom fields), times, trash state, tags,
/// favorite, a login's passkeys, password history, dismissed findings and "hide while locked",
/// a card's dismissed findings and billing-address link.
///
/// # Errors
/// [`crate::Error::Model`] only on an encoder bug.
pub(crate) fn content(item: &Item) -> Result<Content> {
    let mut item = item.clone();
    item.id = ItemId::from_bytes([0; 16]);
    item.vault_id = VaultId::from_bytes([0; 16]);
    item.tags.clear();
    item.favorite = false;
    item.created = Timestamp(0);
    item.modified = Timestamp(0);
    item.deleted_at = None;
    for field in &mut item.custom {
        field.id = None;
    }
    match &mut item.kind {
        ItemKind::Login(login) => {
            login.passkeys.clear();
            login.password_history.clear();
            login.dismissed.clear();
            login.hide_passkey_upgrade = false;
            login.hide_while_locked = false;
        }
        ItemKind::Card(card) => {
            card.dismissed.clear();
            card.billing_address = None;
        }
        _ => {}
    }
    Ok(Content(item.secret_tier_cbor()?))
}

/// Newest `modified` first; ties by id, so every device picks the same item to keep.
fn newest_first(items: &mut [Item]) {
    items.sort_by(|a, b| b.modified.cmp(&a.modified).then(a.id.cmp(&b.id)));
}

/// Adds to `keeper` the tags, favorite, "hide while locked" and passkeys (by credential id)
/// of `other` it lacks. Returns whether `keeper` changed.
fn absorb(keeper: &mut Item, other: &Item) -> bool {
    let mut changed = false;
    for tag in &other.tags {
        if !keeper.tags.contains(tag) {
            keeper.tags.push(tag.clone());
            changed = true;
        }
    }
    if other.favorite && !keeper.favorite {
        keeper.favorite = true;
        changed = true;
    }
    if let (ItemKind::Login(into), ItemKind::Login(from)) = (&mut keeper.kind, &other.kind) {
        if from.hide_while_locked && !into.hide_while_locked {
            into.hide_while_locked = true;
            changed = true;
        }
        for passkey in &from.passkeys {
            if !into
                .passkeys
                .iter()
                .any(|p| p.credential_id == passkey.credential_id)
            {
                into.passkeys.push(passkey.clone());
                changed = true;
            }
        }
    }
    changed
}

/// One group of [`Vault::merge_duplicates`], checked against the current items.
#[derive(Debug)]
struct Merge {
    /// The kept item with what it takes over; `None` if it takes over nothing.
    keeper: Option<Item>,
    trash: Vec<ItemId>,
}

impl Vault {
    /// Groups active items with identical content, sorted by title. The most
    /// recently modified item comes first in each group and is the one
    /// [`Self::merge_duplicates`] keeps. Decrypts only items that share a type
    /// and title with another item. Writes nothing.
    ///
    /// # Errors
    /// [`crate::Error::Integrity`] on tampering; storage or crypto errors.
    pub fn duplicate_groups(&self) -> Result<Vec<Vec<ItemId>>> {
        let mut by_title: HashMap<(ItemType, &str), Vec<ItemId>> = HashMap::new();
        for tier in self.tiers(Scope::Active) {
            by_title
                .entry((tier.item_type, tier.title.as_str()))
                .or_default()
                .push(tier.id);
        }
        let mut groups: Vec<(&str, Vec<ItemId>)> = Vec::new();
        for ((_, title), ids) in by_title.into_iter().filter(|(_, ids)| ids.len() > 1) {
            let mut same: HashMap<Content, Vec<Item>> = HashMap::new();
            for id in ids {
                let item = self.get(id)?;
                same.entry(content(&item)?).or_default().push(item);
            }
            for mut items in same.into_values().filter(|items| items.len() > 1) {
                newest_first(&mut items);
                groups.push((title, items.iter().map(|i| i.id).collect()));
            }
        }
        groups.sort_by(|a, b| a.0.cmp(b.0).then(a.1.cmp(&b.1)));
        Ok(groups.into_iter().map(|(_, ids)| ids).collect())
    }

    /// Resolves each group of `groups` (ids as [`Self::duplicate_groups`] listed them): keeps
    /// its newest active item, which takes over the tags, favorite and passkeys (by credential
    /// id) of the others, and moves to trash the others that are still identical to it. Ids
    /// in trash, changed since or in an earlier group are left alone. All groups in one
    /// transaction; returns the ids moved to trash.
    ///
    /// # Errors
    /// [`crate::Error::NotFound`] for an id not in this vault (nothing changes then);
    /// [`crate::Error::ReadOnly`]; storage or crypto errors.
    pub fn merge_duplicates(&mut self, groups: &[Vec<ItemId>]) -> Result<Vec<ItemId>> {
        self.check_writable()?;
        let mut seen = HashSet::new();
        let mut merges = Vec::new();
        for group in groups {
            self.check_known(group)?;
            let ids: Vec<ItemId> = group
                .iter()
                .copied()
                .filter(|&id| seen.insert(id))
                .collect();
            merges.extend(self.plan_merge(&ids)?);
        }
        self.batch(|v| {
            let mut trashed = Vec::new();
            for merge in merges {
                if let Some(keeper) = merge.keeper {
                    v.put(keeper)?;
                }
                for id in merge.trash {
                    v.trash(id)?;
                    trashed.push(id);
                }
            }
            Ok(trashed)
        })
    }

    /// The [`Merge`] of `ids`, `None` when fewer than two of them are active and identical.
    fn plan_merge(&self, ids: &[ItemId]) -> Result<Option<Merge>> {
        let mut items = Vec::with_capacity(ids.len());
        for &id in ids {
            if self.tier(id).is_some_and(|t| t.deleted_at.is_none()) {
                items.push(self.get(id)?);
            }
        }
        newest_first(&mut items);
        let Some((first, rest)) = items.split_first() else {
            return Ok(None);
        };
        let key = content(first)?;
        let mut keeper = first.clone();
        let mut changed = false;
        let mut trash = Vec::new();
        for other in rest {
            if content(other)? == key {
                changed |= absorb(&mut keeper, other);
                trash.push(other.id);
            }
        }
        Ok((!trash.is_empty()).then(|| Merge {
            keeper: changed.then_some(keeper),
            trash,
        }))
    }
}

#[cfg(test)]
mod tests {
    use rs_pass_model::{
        CustomField, CustomFieldId, CustomKind, Login, PasswordHistoryEntry, SecretText,
    };

    use super::*;

    fn login(pin: &str) -> Item {
        Item {
            id: ItemId::new_random(),
            vault_id: VaultId::new_random(),
            title: "Bank".into(),
            tags: vec!["money".into()],
            favorite: false,
            notes: Some(SecretText::from("branch 12".to_owned())),
            custom: vec![CustomField {
                label: "PIN".into(),
                kind: CustomKind::Hidden,
                value: SecretText::from(pin.to_owned()),
                section: None,
                id: Some(CustomFieldId::new_random()),
            }],
            created: Timestamp(1),
            modified: Timestamp(2),
            deleted_at: None,
            attachments: rs_pass_model::Attachments::default(),
            kind: ItemKind::Login(Login {
                password: Some(SecretText::from("pw".to_owned())),
                ..Login::default()
            }),
        }
    }

    #[test]
    fn ids_times_tags_and_password_history_do_not_count() -> Result<()> {
        let a = login("1234");
        let mut b = login("1234");
        b.tags.clear();
        b.favorite = true;
        b.modified = Timestamp(9);
        b.deleted_at = Some(Timestamp(9));
        if let ItemKind::Login(l) = &mut b.kind {
            l.password_history.push(PasswordHistoryEntry {
                password: SecretText::from("old".to_owned()),
                replaced: Timestamp(3),
            });
        }
        assert_eq!(content(&a)?, content(&b)?);
        Ok(())
    }

    #[test]
    fn a_custom_field_value_counts() -> Result<()> {
        assert_ne!(content(&login("1234"))?, content(&login("1235"))?);
        Ok(())
    }
}
