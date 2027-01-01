//! Multi-select changes and Duplicate (`docs/product/desktop.md` § Layout).

use std::collections::BTreeMap;

use rs_pass_diagnostics::Step;
use rs_pass_model::{ItemId, VaultId};
use serde::Deserialize;
use specta::Type;
use tauri::AppHandle;

use super::super::blocking;
use super::ItemKey;
use crate::error::{CommandResult, ErrorCode, command};
use crate::item_view::parse_vault_id;
use crate::state::Session;

/// Wire form of [`rs_pass_vault::BatchOp`].
#[derive(Debug, Clone, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum BatchOp {
    Trash,
    Restore,
    SetFavorite(bool),
    AddTag(String),
    RemoveTag(String),
}

impl From<BatchOp> for rs_pass_vault::BatchOp {
    fn from(op: BatchOp) -> Self {
        match op {
            BatchOp::Trash => Self::Trash,
            BatchOp::Restore => Self::Restore,
            BatchOp::SetFavorite(on) => Self::SetFavorite(on),
            BatchOp::AddTag(tag) => Self::AddTag(tag),
            BatchOp::RemoveTag(tag) => Self::RemoveTag(tag),
        }
    }
}

/// Applies `op` to the items `ids` (any vaults: one transaction per vault, all or nothing
/// per vault); returns how many changed.
#[tauri::command]
#[specta::specta]
pub async fn item_batch(app: AppHandle, ids: Vec<String>, op: BatchOp) -> CommandResult<u32> {
    command(Step::Edit, async {
        let result = blocking(app.clone(), move |s| batch(s, &ids, &op.into())).await;
        super::refresh_providers(&app);
        result
    })
    .await
}

/// Deletes the trashed items of `ids` for good ("Delete permanently", "Empty trash"); items not
/// in trash are skipped. One transaction per vault; returns how many were purged.
#[tauri::command]
#[specta::specta]
pub async fn item_purge_many(app: AppHandle, ids: Vec<String>) -> CommandResult<u32> {
    command(Step::Purge, async {
        let result = blocking(app.clone(), move |s| purge_many(s, &ids)).await;
        super::refresh_providers(&app);
        result
    })
    .await
}

/// Moves the items `ids` with their history into vault `target`; returns their ids there.
#[tauri::command]
#[specta::specta]
pub async fn item_move_many(
    app: AppHandle,
    ids: Vec<String>,
    target: String,
) -> CommandResult<Vec<String>> {
    command(Step::Edit, async {
        let result = blocking(app.clone(), move |s| move_many(s, &ids, &target)).await;
        super::refresh_providers(&app);
        result
    })
    .await
}

/// New item `title` in the same vault with the fields of `id`, without history or passkeys;
/// returns its id.
#[tauri::command]
#[specta::specta]
pub async fn item_duplicate(app: AppHandle, id: String, title: String) -> CommandResult<String> {
    command(Step::Duplicate, async {
        let result = blocking(app.clone(), move |s| duplicate(s, &id, &title)).await;
        super::refresh_providers(&app);
        result
    })
    .await
}

/// `ids` grouped by the vault holding them; [`ErrorCode::NotFound`] if one is in none.
fn by_vault(s: &Session, ids: &[String]) -> CommandResult<BTreeMap<VaultId, Vec<ItemId>>> {
    let ids = ids
        .iter()
        .map(|id| ItemKey::parse(id))
        .collect::<CommandResult<Vec<_>>>()?;
    s.with_account(|a| {
        let mut out: BTreeMap<VaultId, Vec<ItemId>> = BTreeMap::new();
        for id in ids {
            let vault = id.resolve(a)?.id();
            out.entry(vault).or_default().push(id.item);
        }
        Ok(out)
    })
}

pub(crate) fn batch(
    s: &Session,
    ids: &[String],
    op: &rs_pass_vault::BatchOp,
) -> CommandResult<u32> {
    let groups = by_vault(s, ids)?;
    let mut changed = 0;
    for (vault, ids) in groups {
        let n = s.with_vault_id(vault, |v| Ok(v.apply_batch(&ids, op)?))?;
        changed += u32::try_from(n).unwrap_or(u32::MAX);
    }
    Ok(changed)
}

pub(crate) fn purge_many(s: &Session, ids: &[String]) -> CommandResult<u32> {
    let groups = by_vault(s, ids)?;
    let mut purged = 0;
    for (vault, ids) in groups {
        let n = s.with_vault_id(vault, |v| Ok(v.purge_many(&ids)?))?;
        purged += u32::try_from(n).unwrap_or(u32::MAX);
    }
    Ok(purged)
}

pub(crate) fn move_many(s: &Session, ids: &[String], target: &str) -> CommandResult<Vec<String>> {
    let target = parse_vault_id(target)?;
    let groups = by_vault(s, ids)?;
    s.with_account(|a| {
        let mut out = Vec::new();
        for (source, ids) in groups {
            if source == target {
                out.extend(ids.iter().map(ToString::to_string));
                continue;
            }
            let (from, to) = a.pair(source, target).ok_or(ErrorCode::NotFound)?;
            out.extend(from.move_items(&ids, to)?.iter().map(ToString::to_string));
        }
        Ok(out)
    })
}

pub(crate) fn duplicate(s: &Session, id: &str, title: &str) -> CommandResult<String> {
    let id = ItemKey::parse(id)?;
    let title = title.trim();
    if title.is_empty() {
        return Err(ErrorCode::InvalidInput.into());
    }
    id.with(s, |v, id| {
        Ok(v.duplicate(id, title.to_owned())?.to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::tests::{PASSWORD, login, session};
    use crate::commands::{items, vault};

    fn titled(title: &str) -> crate::item_view::ItemInput {
        let mut input = login(Some("pw"));
        input.title = title.to_owned();
        input
    }

    #[test]
    fn batch_and_duplicate_through_the_session() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        vault::create(&s, &secrecy::SecretString::from(PASSWORD))?;
        let a = items::create(&s, &titled("A"))?;
        let b = items::create(&s, &titled("B"))?;
        let ids = [a.clone(), b];
        assert_eq!(
            batch(&s, &ids, &rs_pass_vault::BatchOp::SetFavorite(true))?,
            2
        );
        assert_eq!(
            batch(&s, &ids, &rs_pass_vault::BatchOp::SetFavorite(true))?,
            0
        );

        let copy = duplicate(&s, &a, "Copy of A")?;
        let listed = items::list(&s, &crate::item_view::ItemFilter::default())?;
        let titles: Vec<&str> = listed.iter().map(|i| i.title.as_str()).collect();
        assert_eq!(titles, ["A", "B", "Copy of A"]);
        let copied = listed
            .iter()
            .find(|i| i.id == copy)
            .ok_or(ErrorCode::NotFound)?;
        assert!(copied.favorite && copied.created.is_some() && copied.last_used.is_none());

        assert_eq!(batch(&s, &ids, &rs_pass_vault::BatchOp::Trash)?, 2);
        let err = batch(&s, &[a, "no-such".into()], &rs_pass_vault::BatchOp::Restore);
        assert_eq!(err.err().map(|e| e.code), Some(ErrorCode::InvalidInput));

        let mut purge = ids.to_vec();
        purge.push(copy);
        assert_eq!(purge_many(&s, &purge)?, 2, "the copy is not in trash");
        let left = items::list(&s, &crate::item_view::ItemFilter::default())?;
        assert_eq!(left.len(), 1);
        Ok(())
    }
}
