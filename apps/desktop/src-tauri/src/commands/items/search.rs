//! Item search box and Quick Access: fuzzy match over the index tier (`Vault::search`).

use rs_pass_diagnostics::Step;
use rs_pass_model::IndexTier;
use tauri::AppHandle;

use super::super::blocking;
use crate::error::{CommandResult, command};
use crate::item_view::{ItemFilter, Kind, parse_vault_id};
use crate::state::Session;

/// Ids of the items in `filter` matching `query` (as `Vault::search`), best first within each
/// vault; vaults in account order (personal first), at most `limit`.
#[tauri::command]
#[specta::specta]
pub async fn item_search(
    app: AppHandle,
    query: String,
    filter: ItemFilter,
    limit: Option<u32>,
) -> CommandResult<Vec<String>> {
    command(Step::Search, async {
        blocking(app, move |s| search(s, &query, &filter, limit)).await
    })
    .await
}

pub(crate) fn search(
    s: &Session,
    query: &str,
    filter: &ItemFilter,
    limit: Option<u32>,
) -> CommandResult<Vec<String>> {
    let scope = filter.scope();
    let only = filter.vault.as_deref().map(parse_vault_id).transpose()?;
    let limit = limit.map_or(usize::MAX, |n| n as usize);
    s.with_account(|a| {
        let mut out = Vec::new();
        for v in a
            .vaults()
            .iter()
            .filter(|v| only.is_none_or(|id| v.id() == id))
        {
            let hits = v.search(query, scope)?;
            out.extend(
                hits.iter()
                    .filter(|t| matches(t, filter))
                    .take(limit - out.len())
                    .map(|t| super::qualified(v.id(), t.id)),
            );
            if out.len() == limit {
                break;
            }
        }
        Ok(out)
    })
}

fn matches(tier: &IndexTier, filter: &ItemFilter) -> bool {
    filter.favorite.is_none_or(|f| !f || tier.favorite)
        && filter.kind.is_none_or(|k| k == Kind::from(tier.item_type))
        && filter.tag.as_ref().is_none_or(|t| tier.tags.contains(t))
}

#[cfg(test)]
mod tests {
    use secrecy::SecretString;

    use super::search;
    use crate::commands::tests::{PASSWORD, login, session};
    use crate::commands::{items, vault};
    use crate::error::CommandResult;
    use crate::item_view::{FieldValue, ItemFilter, Kind};
    use crate::state::Session;

    /// Ids of a favorite login "Mail", the login "GitHub" and a note "GitHub recovery".
    fn mail_github_and_note(s: &Session) -> CommandResult<[String; 3]> {
        let mut mail = login(None);
        mail.title = "Mail".into();
        mail.favorite = true;
        mail.fields.insert(
            "urls".into(),
            FieldValue::List(vec!["https://mail.example.com".into()]),
        );
        let mail = items::create(s, &mail)?;
        let github = items::create(s, &login(None))?;
        let mut note = login(None);
        note.kind = Kind::Note;
        note.title = "GitHub recovery".into();
        note.fields.clear();
        note.secrets.clear();
        Ok([mail, github, items::create(s, &note)?])
    }

    #[test]
    fn ranked_ids_within_the_filter_up_to_the_limit() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        vault::create(&s, &SecretString::from(PASSWORD))?;
        let [mail, github, note] = mail_github_and_note(&s)?;
        let all = ItemFilter::default();
        let scoped = |id: &str| format!("{}:{id}", crate::commands::tests::personal(&s));
        let raw = github.clone();
        let [mail, github, note] = [mail, github, note].map(|id| scoped(&id));

        assert_eq!(
            search(&s, "github", &all, None)?,
            [github.clone(), note.clone()]
        );
        assert_eq!(
            search(&s, "github", &all, Some(1))?,
            std::slice::from_ref(&github)
        );
        let notes = ItemFilter {
            kind: Some(Kind::Note),
            ..ItemFilter::default()
        };
        assert_eq!(search(&s, "github", &notes, None)?, [note]);
        let favorites = ItemFilter {
            favorite: Some(true),
            ..ItemFilter::default()
        };
        assert_eq!(search(&s, "m", &favorites, None)?, [mail]);
        assert_eq!(search(&s, "zzzz", &all, None)?, Vec::<String>::new());

        let id = crate::item_view::parse_id(&raw)?;
        s.with_item_vault(id, |v| Ok(v.trash(id)?))?;
        let trash = ItemFilter {
            trashed: Some(true),
            ..ItemFilter::default()
        };
        assert_eq!(
            search(&s, "github", &trash, None)?,
            std::slice::from_ref(&github)
        );
        let every = ItemFilter {
            with_trash: Some(true),
            ..ItemFilter::default()
        };
        let listed = items::list(&s, &every)?;
        let trashed: Vec<_> = listed.iter().filter(|i| i.trashed).map(|i| &i.id).collect();
        assert_eq!(
            (listed.len(), trashed),
            (3, vec![&raw]),
            "one list for both views"
        );
        Ok(())
    }
}
