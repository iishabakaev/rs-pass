//! Logins with a plain `http://` URL: the password crosses the network unencrypted.

use rs_pass_model::{Item, ItemId, ItemKind, UrlRule};

pub(crate) fn find(items: &[Item]) -> Vec<ItemId> {
    items
        .iter()
        .filter(|i| i.deleted_at.is_none())
        .filter(|item| match &item.kind {
            ItemKind::Login(login) => login.urls.iter().any(|u| {
                !matches!(u.rule, UrlRule::Regex | UrlRule::Never)
                    && u.url
                        .trim()
                        .get(..7)
                        .is_some_and(|s| s.eq_ignore_ascii_case("http://"))
            }),
            _ => false,
        })
        .map(|item| item.id)
        .collect()
}
