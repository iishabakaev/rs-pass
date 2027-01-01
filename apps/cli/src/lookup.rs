//! `<item>` argument: UUID, page URL (best match under the URL rules), exact title, or unique
//! search match.

use std::fmt::Write as _;

use anyhow::bail;
use rs_pass_model::{IndexTier, ItemId};
use rs_pass_vault::{Scope, Vault};

pub(crate) fn resolve(vault: &Vault, query: &str, scope: Scope) -> anyhow::Result<ItemId> {
    if let Ok(id) = query.parse() {
        return Ok(id);
    }
    let lower = query.get(..8).unwrap_or(query).to_ascii_lowercase();
    if lower.starts_with("https://") || lower.starts_with("http://") {
        let tiers = vault.list(scope)?;
        let ranked = rs_pass_autofill::rank(query, &tiers);
        // Only the tightest match counts: an exact URL beats every domain match.
        let best = ranked.first().map(|(_, kind)| *kind);
        let rows: Vec<IndexTier> = ranked
            .into_iter()
            .filter(|(_, kind)| Some(*kind) == best)
            .map(|(row, _)| row.clone())
            .collect();
        return match rows.as_slice() {
            [one] => Ok(one.id),
            [] => bail!("no login matches {query:?}"),
            many => bail!(
                "{query:?} matches several logins; use an id:{}",
                candidates(many)
            ),
        };
    }
    match by_title(vault, query, scope)?.as_slice() {
        [one] => Ok(one.id),
        [] => bail!("{}", not_found(vault, query, scope)?),
        many => bail!("{query:?} is ambiguous; use an id:{}", candidates(many)),
    }
}

/// Exact titles (case-insensitive), else search matches.
fn by_title(vault: &Vault, query: &str, scope: Scope) -> anyhow::Result<Vec<IndexTier>> {
    let exact: Vec<IndexTier> = vault
        .list(scope)?
        .into_iter()
        .filter(|row| row.title.eq_ignore_ascii_case(query))
        .collect();
    Ok(if exact.is_empty() {
        vault.search(query, scope)?
    } else {
        exact
    })
}

/// Why nothing in `scope` matches: the item may be on the other side of the trash.
fn not_found(vault: &Vault, query: &str, scope: Scope) -> anyhow::Result<String> {
    let other = match scope {
        Scope::Active => Scope::Trash,
        Scope::Trash => Scope::Active,
        Scope::All => return Ok(format!("no item matches {query:?}")),
    };
    Ok(match (by_title(vault, query, other)?.is_empty(), scope) {
        (true, _) => format!("no item matches {query:?}"),
        (false, Scope::Active) => {
            format!("{query:?} is in trash (`rs-pass restore` takes it out)")
        }
        (false, _) => format!("{query:?} is not in trash"),
    })
}

fn candidates(rows: &[IndexTier]) -> String {
    rows.iter().fold(String::new(), |mut out, row| {
        let _ = write!(out, "\n  {}  {}", row.id, row.title);
        out
    })
}
