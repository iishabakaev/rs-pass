//! Identical items already in the vaults (`docs/product/health.md` § Duplicate items). Items
//! are compared in Rust; only index-tier summaries cross IPC.

use std::collections::BTreeMap;

use rs_pass_diagnostics::Step;
use rs_pass_model::{ItemId, VaultId};
use serde::Serialize;
use specta::Type;
use tauri::AppHandle;

use super::super::blocking;
use super::{ItemKey, qualified};
use crate::error::{CommandResult, ErrorCode, command};
use crate::item_view::{self, ItemSummary};
use crate::state::Session;

#[derive(Debug, Serialize, Type)]
pub struct DuplicateGroup {
    pub vault_id: String,
    /// Two or more identical items; the first (newest modified) is the one kept.
    pub items: Vec<ItemSummary>,
}

#[derive(Debug, Serialize, Type)]
pub struct DuplicatesResolved {
    /// Moved to trash (Undo restores them).
    pub trashed: Vec<String>,
    /// Groups left alone: their vault is read-only for this account.
    pub read_only: u32,
}

/// Groups of identical active items, per vault.
#[tauri::command]
#[specta::specta]
pub async fn item_duplicates(app: AppHandle) -> CommandResult<Vec<DuplicateGroup>> {
    command(Step::Health, async { blocking(app, list).await }).await
}

/// Per group (ids as `item_duplicates` listed them): keeps the newest item, gives it the
/// others' tags, favorite and passkeys, and moves the others to trash. One transaction per
/// vault; groups of read-only vaults are skipped and counted.
#[tauri::command]
#[specta::specta]
pub async fn item_duplicates_resolve(
    app: AppHandle,
    groups: Vec<Vec<String>>,
) -> CommandResult<DuplicatesResolved> {
    command(Step::Edit, async {
        let result = blocking(app.clone(), move |s| resolve(s, &groups)).await;
        super::refresh_providers(&app);
        result
    })
    .await
}

pub(crate) fn list(s: &Session) -> CommandResult<Vec<DuplicateGroup>> {
    s.with_account(|a| {
        let mut out = Vec::new();
        for v in a.vaults() {
            let vault = v.id().to_string();
            for group in v.duplicate_groups()? {
                out.push(DuplicateGroup {
                    vault_id: vault.clone(),
                    items: group
                        .iter()
                        .filter_map(|&id| v.tier(id))
                        .map(|tier| item_view::summary(tier, &vault))
                        .collect(),
                });
            }
        }
        Ok(out)
    })
}

pub(crate) fn resolve(s: &Session, groups: &[Vec<String>]) -> CommandResult<DuplicatesResolved> {
    let groups = groups
        .iter()
        .map(|g| g.iter().map(|id| ItemKey::parse(id)).collect())
        .collect::<CommandResult<Vec<Vec<ItemKey>>>>()?;
    s.with_account(|a| {
        let mut by_vault: BTreeMap<VaultId, Vec<Vec<ItemId>>> = BTreeMap::new();
        for group in groups {
            let Some(&first) = group.first() else {
                continue;
            };
            let vault = first.resolve(a)?.id();
            let mut ids = Vec::with_capacity(group.len());
            for key in group {
                if key.resolve(a)?.id() != vault {
                    return Err(ErrorCode::InvalidInput.into());
                }
                ids.push(key.item);
            }
            by_vault.entry(vault).or_default().push(ids);
        }
        let mut out = DuplicatesResolved {
            trashed: Vec::new(),
            read_only: 0,
        };
        for (vault, groups) in by_vault {
            let v = a.vault(vault).ok_or(ErrorCode::NotFound)?;
            match v.merge_duplicates(&groups) {
                Ok(trashed) => out
                    .trashed
                    .extend(trashed.iter().map(|&id| qualified(vault, id))),
                Err(rs_pass_vault::Error::ReadOnly | rs_pass_vault::Error::NotMember) => {
                    out.read_only += u32::try_from(groups.len()).unwrap_or(u32::MAX);
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(out)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::items::bulk;
    use crate::commands::tests::{PASSWORD, login, session};
    use crate::commands::{items, vault};
    use crate::item_view::ItemFilter;

    #[test]
    fn identical_items_are_listed_and_all_but_the_newest_trashed() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        vault::create(&s, &secrecy::SecretString::from(PASSWORD))?;
        let mut starred = login(Some("pw"));
        starred.favorite = true;
        starred.tags = vec!["home".to_owned()];
        let ids = [
            items::create(&s, &login(Some("pw")))?,
            items::create(&s, &starred)?,
            items::create(&s, &login(Some("pw")))?,
        ];
        items::create(&s, &login(Some("other")))?;

        let groups = list(&s)?;
        assert_eq!(groups.len(), 1);
        let group = &groups[0];
        let mut listed: Vec<&str> = group.items.iter().map(|i| i.id.as_str()).collect();
        listed.sort_unstable();
        let mut expected: Vec<&str> = ids.iter().map(String::as_str).collect();
        expected.sort_unstable();
        assert_eq!(listed, expected, "another password is no duplicate");

        let ids: Vec<Vec<String>> = groups
            .iter()
            .map(|g| g.items.iter().map(|i| i.id.clone()).collect())
            .collect();
        let resolved = resolve(&s, &ids)?;
        assert_eq!((resolved.trashed.len(), resolved.read_only), (2, 0));
        let kept = items::get(&s, &group.items[0].id)?;
        assert!(kept.favorite && kept.tags.contains(&"home".to_owned()));
        assert_eq!(list(&s)?.len(), 0);
        assert_eq!(items::list(&s, &ItemFilter::default())?.len(), 2);

        let restored = bulk::batch(&s, &resolved.trashed, &rs_pass_vault::BatchOp::Restore)?;
        assert_eq!(restored, 2, "a normal trash move: Undo restores");
        Ok(())
    }
}
