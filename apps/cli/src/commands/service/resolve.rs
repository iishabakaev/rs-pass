//! Vault, item and field lookup for machines: ids, id prefixes and exact titles only, never
//! fuzzy, so a new item cannot change what a reference resolves to.

use rs_pass_model::{Item, ItemId, Reference, VaultId};
use rs_pass_vault::{Error, Scope, Vault};
use zeroize::Zeroizing;

use crate::commands::Usage;
use crate::field::item_fields;

/// `rs-pass://<vault>/<item>/<field>` → percent-decoded segments.
pub(crate) fn reference(text: &str) -> anyhow::Result<(String, String, String)> {
    let r = Reference::parse(text)
        .ok_or_else(|| Usage("expected rs-pass://<vault>/<item>/<field>".into()))?;
    Ok((r.vault, r.item, r.field))
}

/// The one vault of `vaults` whose id is `query` or starts with it.
pub(crate) fn vault(vaults: &[VaultId], query: &str) -> Option<VaultId> {
    let query = query.trim().to_ascii_lowercase();
    if query.is_empty() {
        return None;
    }
    let mut matches = vaults
        .iter()
        .filter(|id| id.to_string().starts_with(&query));
    match (matches.next(), matches.next()) {
        (Some(id), None) => Some(*id),
        _ => None,
    }
}

/// Item outside trash by id or unique exact title; `None` if none or ambiguous.
pub(crate) fn item(vault: &Vault, query: &str) -> anyhow::Result<Option<Item>> {
    let id = if let Ok(id) = query.parse::<ItemId>() {
        id
    } else {
        let rows = vault.list(Scope::Active)?;
        let mut matches = rows.iter().filter(|row| row.title == query);
        match (matches.next(), matches.next()) {
            (Some(row), None) => row.id,
            _ => return Ok(None),
        }
    };
    match vault.get(id) {
        Ok(item) if item.deleted_at.is_none() => Ok(Some(item)),
        Ok(_) | Err(Error::NotFound(_)) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Every field with a value, by the names `get --field` takes.
pub(crate) fn fields(item: &Item) -> Vec<(String, Zeroizing<String>)> {
    item_fields(item)
        .into_iter()
        .filter_map(|f| {
            let value = Zeroizing::new(f.value?.into_owned());
            Some((f.name.into_owned(), value))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_prefix_must_be_unique() {
        let a: VaultId = "aaaa0000-0000-4000-8000-000000000000".parse().expect("id");
        let b: VaultId = "aaab0000-0000-4000-8000-000000000000".parse().expect("id");
        assert_eq!(vault(&[a, b], "AAAA"), Some(a));
        assert_eq!(vault(&[a, b], "aaa"), None);
        assert_eq!(vault(&[a, b], ""), None);
        assert_eq!(vault(&[a, b], &b.to_string()), Some(b));
    }
}
