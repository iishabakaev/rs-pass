//! Android app targets: item URL `androidapp://<package>` (`docs/tech/mobile.md`).

use rs_pass_model::{IndexTier, UrlMatch, UrlRule};

use crate::MatchKind;

const SCHEME: &str = "androidapp://";

/// Items with a URL `androidapp://<package>` (scheme case-insensitive, package exact), all
/// [`MatchKind::Exact`]; favorites first, input order otherwise. Deleted (trashed) items,
/// regex and never rules are skipped.
#[must_use]
pub fn rank_app<'a>(
    package: &str,
    items: impl IntoIterator<Item = &'a IndexTier>,
) -> Vec<(&'a IndexTier, MatchKind)> {
    if package.is_empty() {
        return Vec::new();
    }
    let mut ranked: Vec<_> = items
        .into_iter()
        .filter(|item| item.deleted_at.is_none())
        .filter(|item| item.urls.iter().any(|u| is_app(u, package)))
        .map(|item| (item, MatchKind::Exact))
        .collect();
    ranked.sort_by_key(|(item, _)| !item.favorite);
    ranked
}

fn is_app(url: &UrlMatch, package: &str) -> bool {
    if matches!(url.rule, UrlRule::Regex | UrlRule::Never) {
        return false;
    }
    let raw = url.url.trim();
    raw.get(..SCHEME.len())
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case(SCHEME))
        && raw.get(SCHEME.len()..) == Some(package)
}

#[cfg(test)]
mod tests {
    use rs_pass_model::{ItemId, ItemType, Timestamp};

    use super::*;

    fn tier(title: &str, favorite: bool, url: &str, rule: UrlRule) -> IndexTier {
        IndexTier {
            id: ItemId::new_random(),
            item_type: ItemType::Login,
            title: title.into(),
            favorite,
            tags: Vec::new(),
            urls: vec![UrlMatch {
                url: url.into(),
                rule,
            }],
            username: None,
            card_brand: None,
            card_last4: None,
            ssh_public_key: None,
            ssh_fingerprint: None,
            ssh_hosts: Vec::new(),
            age_recipient: None,
            openbao_address: None,
            openbao_namespace: None,
            deleted_at: None,
            passkeys: Vec::new(),
        }
    }

    fn titles(package: &str, items: &[IndexTier]) -> Vec<String> {
        rank_app(package, items)
            .into_iter()
            .map(|(t, kind)| {
                assert_eq!(kind, MatchKind::Exact);
                t.title.clone()
            })
            .collect()
    }

    #[test]
    fn exact_package_matches_case_insensitive_scheme() {
        let items = [
            tier("a", false, "androidapp://com.example.mail", UrlRule::Domain),
            tier("b", false, "AndroidApp://com.example.mail", UrlRule::Exact),
            tier("c", false, "androidapp://com.example.MAIL", UrlRule::Domain),
            tier(
                "d",
                false,
                "androidapp://com.example.mail.evil",
                UrlRule::Domain,
            ),
            tier("e", false, "androidapp://com.example", UrlRule::Domain),
            tier("f", false, "https://com.example.mail", UrlRule::Domain),
            tier("g", false, "androidapp://com.example.mail", UrlRule::Regex),
        ];
        assert_eq!(titles("com.example.mail", &items), ["a", "b"]);
        assert_eq!(titles("", &items), Vec::<String>::new());
    }

    #[test]
    fn trashed_skipped_and_favorites_first() {
        let mut trashed = tier("t", true, "androidapp://p.q", UrlRule::Domain);
        trashed.deleted_at = Some(Timestamp(1));
        let items = [
            tier("plain", false, "androidapp://p.q", UrlRule::Domain),
            trashed,
            tier("fav", true, "androidapp://p.q", UrlRule::Domain),
        ];
        assert_eq!(titles("p.q", &items), ["fav", "plain"]);
    }
}
