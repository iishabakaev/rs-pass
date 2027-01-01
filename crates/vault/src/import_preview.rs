//! What an import would do, before it does it (`docs/product/import-export.md` § Preview):
//! counts per type and duplicates of items already in the vault or earlier in the file: logins
//! with the same site and username, and items of any type identical to one
//! ([`crate::identical`]). A duplicate-free import adds the new passkeys of skipped logins to
//! the login they duplicate.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};

use rs_pass_model::{IndexTier, Item, ItemId, ItemKind, ItemType, Login, Passkey, UrlMatch};

#[cfg(doc)]
use crate::Error;
use crate::identical::{Content, content};
use crate::index::Index;
use crate::record::SignedRecord;
use crate::{ImportReport, Result, Scope, Vault};

/// [`Vault::import_preview`] result.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportPreview {
    pub total: usize,
    /// Items per type, in first-seen order.
    pub by_type: Vec<(ItemType, usize)>,
    /// Of `total`, arriving in trash.
    pub trashed: usize,
    pub duplicates: Vec<ImportDuplicate>,
}

/// An item of the file that is already present.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportDuplicate {
    /// Position in the file's items.
    pub index: usize,
    pub title: String,
    /// The vault's item it duplicates; `None`: an earlier item of the same file.
    pub existing: Option<ItemId>,
    pub reason: DuplicateReason,
    /// Its passkeys that [`Vault::import_new`] adds to the login it duplicates: credential ids
    /// neither in the vault (trash included) nor earlier in the file. 0 for a login in trash.
    pub passkeys: usize,
}

/// Why an [`ImportDuplicate`] counts as one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DuplicateReason {
    /// A login with the same first site and username.
    SameLogin,
    /// Same type, title and every field and secret value (`docs/product/import-export.md`
    /// § Identical items).
    Identical,
}

/// Where [`Vault::import_new`] puts the new passkeys of a skipped duplicate.
#[derive(Debug, Clone, Copy)]
enum Target {
    Vault(ItemId),
    /// Position of the file's first item it duplicates (imported).
    File(usize),
}

/// New passkeys of the duplicate at `from`: positions in its `passkeys`.
#[derive(Debug)]
struct Merge {
    from: usize,
    into: Target,
    passkeys: Vec<usize>,
}

/// Login identity for duplicates: first site (web host without `www.`, or Android package)
/// and username, both lower-case. Logins without either never count as duplicates.
fn key(urls: &[UrlMatch], username: Option<&str>) -> Option<(String, String)> {
    let username = username.map(str::trim).filter(|u| !u.is_empty())?;
    let site = urls.iter().find_map(|u| site(&u.url))?;
    Some((site, username.to_lowercase()))
}

fn site(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if let Some(package) = raw
        .get(..13)
        .filter(|s| s.eq_ignore_ascii_case("androidapp://"))
        .and_then(|_| raw.get(13..))
    {
        return Some(format!("androidapp://{package}"));
    }
    let url = if raw.contains("://") {
        url::Url::parse(raw).ok()?
    } else {
        url::Url::parse(&format!("https://{raw}")).ok()?
    };
    let host = url.host_str()?.trim_end_matches('.').to_ascii_lowercase();
    Some(host.strip_prefix("www.").unwrap_or(&host).to_owned())
}

fn login_passkeys(item: &Item) -> &[Passkey] {
    match &item.kind {
        ItemKind::Login(l) => &l.passkeys,
        _ => &[],
    }
}

fn item_key(item: &Item) -> Option<(String, String)> {
    match &item.kind {
        ItemKind::Login(l) => key(&l.urls, l.username.as_deref()),
        _ => None,
    }
}

fn tier_key(tier: &IndexTier) -> Option<(String, String)> {
    (tier.item_type == ItemType::Login)
        .then(|| key(&tier.urls, tier.username.as_deref()))
        .flatten()
}

/// What the file's items are compared with: the vault's active items and the file's earlier
/// ones that are no duplicates themselves.
struct Known {
    logins: HashMap<(String, String), ItemId>,
    first_logins: HashMap<(String, String), usize>,
    /// Active items of the vault sharing type and title with an item of the file.
    contents: HashMap<Content, ItemId>,
    first_contents: HashMap<Content, usize>,
}

impl Known {
    fn new(vault: &Vault, index: &Index, latest: &[SignedRecord], items: &[Item]) -> Result<Self> {
        let titles: HashSet<(ItemType, &str)> = items
            .iter()
            .map(|i| (i.kind.item_type(), i.title.as_str()))
            .collect();
        let mut contents = HashMap::new();
        for signed in latest {
            if let Some(tier) = index.get(signed.record.id)
                && tier.deleted_at.is_none()
                && titles.contains(&(tier.item_type, tier.title.as_str()))
            {
                let item = signed.open_item(&vault.keys, tier)?;
                // Identical titles tie on ID in the index.
                let id = contents.entry(content(&item)?).or_insert(tier.id);
                *id = (*id).min(tier.id);
            }
        }
        Ok(Self {
            logins: index
                .tiers(Scope::Active)
                .filter_map(|t| tier_key(t).map(|k| (k, t.id)))
                .collect(),
            first_logins: HashMap::new(),
            contents,
            first_contents: HashMap::new(),
        })
    }

    /// What the item at `index` duplicates, if anything; else it is remembered as a first.
    fn duplicate(
        &mut self,
        index: usize,
        item: &Item,
    ) -> Result<Option<(Target, DuplicateReason)>> {
        if let Some(key) = item_key(item) {
            if let Some(&id) = self.logins.get(&key) {
                return Ok(Some((Target::Vault(id), DuplicateReason::SameLogin)));
            }
            match self.first_logins.entry(key) {
                Entry::Occupied(e) => {
                    return Ok(Some((Target::File(*e.get()), DuplicateReason::SameLogin)));
                }
                Entry::Vacant(e) => {
                    e.insert(index);
                }
            }
        }
        let content = content(item)?;
        if let Some(&id) = self.contents.get(&content) {
            return Ok(Some((Target::Vault(id), DuplicateReason::Identical)));
        }
        Ok(match self.first_contents.entry(content) {
            Entry::Occupied(e) => Some((Target::File(*e.get()), DuplicateReason::Identical)),
            Entry::Vacant(e) => {
                e.insert(index);
                None
            }
        })
    }
}

impl Vault {
    /// Counts and duplicates of `items` (as parsed by `rs-pass-import-export`) against this
    /// vault's active items. Decrypts only the vault's items sharing type and title with an
    /// item of the file. Writes nothing.
    ///
    /// # Errors
    /// Storage or crypto errors.
    pub fn import_preview(&self, items: &[Item]) -> Result<ImportPreview> {
        let (index, latest) = self.snapshot()?;
        Ok(self.plan(&index, &latest, items)?.0)
    }

    /// [`Self::import_preview`] and the passkey merges of its duplicates.
    fn plan(
        &self,
        index: &Index,
        latest: &[SignedRecord],
        items: &[Item],
    ) -> Result<(ImportPreview, Vec<Merge>)> {
        let mut known = Known::new(self, index, latest, items)?;
        // Credential ids that stay unique: the vault's, then each imported login's.
        let mut credentials: HashSet<&[u8]> = index
            .tiers(Scope::All)
            .flat_map(|t| t.passkeys.iter().map(|p| p.credential_id.as_slice()))
            .collect();
        let mut preview = ImportPreview {
            total: items.len(),
            ..ImportPreview::default()
        };
        let mut merges = Vec::new();
        for (index, item) in items.iter().enumerate() {
            let kind = item.kind.item_type();
            match preview.by_type.iter_mut().find(|(t, _)| *t == kind) {
                Some((_, n)) => *n += 1,
                None => preview.by_type.push((kind, 1)),
            }
            preview.trashed += usize::from(item.deleted_at.is_some());
            let passkeys = login_passkeys(item);
            let Some((into, reason)) = known.duplicate(index, item)? else {
                credentials.extend(passkeys.iter().map(|p| p.credential_id.as_slice()));
                continue;
            };
            let new: Vec<usize> = if item.deleted_at.is_none() {
                passkeys
                    .iter()
                    .enumerate()
                    .filter(|(_, p)| credentials.insert(p.credential_id.as_slice()))
                    .map(|(i, _)| i)
                    .collect()
            } else {
                Vec::new()
            };
            preview.duplicates.push(ImportDuplicate {
                index,
                title: item.title.clone(),
                existing: match into {
                    Target::Vault(id) => Some(id),
                    Target::File(_) => None,
                },
                reason,
                passkeys: new.len(),
            });
            if !new.is_empty() {
                merges.push(Merge {
                    from: index,
                    into,
                    passkeys: new,
                });
            }
        }
        Ok((preview, merges))
    }

    /// [`Self::import`] without the items [`Self::import_preview`] calls duplicates. The new
    /// passkeys of skipped logins go to the login each one duplicates: an edit of the vault's
    /// login (its version before stays in history), or the file's first login before it is
    /// imported. All or nothing. Returns the report and the number of duplicates left out.
    ///
    /// # Errors
    /// As [`Self::import`], including when an existing login would receive passkeys.
    pub fn import_new(&mut self, items: Vec<Item>) -> Result<(ImportReport, usize)> {
        self.batch(|vault| vault.import_distinct(items))
    }

    fn import_distinct(&mut self, items: Vec<Item>) -> Result<(ImportReport, usize)> {
        let (index, latest) = self.snapshot()?;
        let (preview, merges) = self.plan(&index, &latest, &items)?;
        self.use_snapshot(index, latest);
        let skip: HashSet<usize> = preview.duplicates.iter().map(|d| d.index).collect();
        let mut slots: Vec<Option<Item>> = items.into_iter().map(Some).collect();
        let mut into_vault: Vec<(ItemId, Vec<Passkey>)> = Vec::new();
        let mut added = 0;
        for merge in merges {
            let passkeys = take_passkeys(slots.get_mut(merge.from), &merge.passkeys);
            added += passkeys.len();
            match merge.into {
                Target::File(first) => {
                    if let Some(login) = slots.get_mut(first).and_then(|s| login_mut(s.as_mut())) {
                        login.passkeys.extend(passkeys);
                    }
                }
                Target::Vault(id) => match into_vault.iter_mut().find(|(t, _)| *t == id) {
                    Some((_, all)) => all.extend(passkeys),
                    None => into_vault.push((id, passkeys)),
                },
            }
        }
        let kept: Vec<Item> = slots
            .into_iter()
            .enumerate()
            .filter(|(i, _)| !skip.contains(i))
            .filter_map(|(_, item)| item)
            .collect();
        for (id, passkeys) in into_vault {
            self.add_passkeys(id, passkeys)?;
        }
        let mut report = self.import(kept)?;
        report.passkeys_added = added;
        Ok((report, skip.len()))
    }
}

fn login_mut(item: Option<&mut Item>) -> Option<&mut Login> {
    match item.map(|i| &mut i.kind) {
        Some(ItemKind::Login(login)) => Some(login),
        _ => None,
    }
}

/// The passkeys at `positions` of the login in `slot`, taken out of it.
fn take_passkeys(slot: Option<&mut Option<Item>>, positions: &[usize]) -> Vec<Passkey> {
    let Some(login) = slot.and_then(|s| login_mut(s.as_mut())) else {
        return Vec::new();
    };
    std::mem::take(&mut login.passkeys)
        .into_iter()
        .enumerate()
        .filter(|(i, _)| positions.contains(i))
        .map(|(_, p)| p)
        .collect()
}
