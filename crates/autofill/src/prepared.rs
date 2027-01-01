//! Item URLs parsed once, for ranking many pages against the same items (an unlocked
//! vault's index keeps them with each item).

use rs_pass_model::{IndexTier, UrlMatch, UrlRule};
use url::Url;
use zeroize::Zeroize;

use super::{MatchKind, Page, parse_item};

/// One [`UrlMatch`] of an item, parsed for [`rank_prepared`]. Wipes its copy of the URL on
/// drop.
#[derive(Debug)]
pub struct ItemUrl(Option<Url>);

impl ItemUrl {
    /// Nothing is kept for `Never` and `Regex` rules (matched from the raw text) or an
    /// invalid URL.
    #[must_use]
    pub fn new(item: &UrlMatch) -> Self {
        Self(match item.rule {
            UrlRule::Never | UrlRule::Regex => None,
            _ => parse_item(&item.url),
        })
    }

    pub(crate) fn url(&self) -> Option<&Url> {
        self.0.as_ref()
    }
}

impl Drop for ItemUrl {
    fn drop(&mut self) {
        if let Some(url) = self.0.take() {
            String::from(url).zeroize();
        }
    }
}

/// [`crate::rank`] over items whose URLs were parsed by [`ItemUrl::new`]: `urls[i]` belongs
/// to `tier.urls[i]`. Same result, without parsing every item URL per page.
#[must_use]
pub fn rank_prepared<'a>(
    page: &str,
    items: impl IntoIterator<Item = (&'a IndexTier, &'a [ItemUrl])>,
) -> Vec<(&'a IndexTier, MatchKind)> {
    let Some(page) = Page::parse(page) else {
        return Vec::new();
    };
    let mut ranked: Vec<_> = items
        .into_iter()
        .filter(|(item, _)| item.deleted_at.is_none())
        .filter_map(|(item, urls)| {
            let best = item
                .urls
                .iter()
                .zip(urls)
                .filter_map(|(raw, parsed)| page.match_prepared(raw, parsed))
                .min()?;
            Some((item, best))
        })
        .collect();
    ranked.sort_by_key(|(item, kind)| (*kind, !item.favorite));
    ranked
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rank;
    use crate::tests::tier;

    #[test]
    fn prepared_ranking_equals_ranking_raw_urls() {
        let mut trashed = tier("trashed", true, &[("example.com", UrlRule::Domain)]);
        trashed.deleted_at = Some(rs_pass_model::Timestamp(1));
        let items = [
            tier(
                "regex",
                true,
                &[(r"https://.*\.example\.com/.*", UrlRule::Regex)],
            ),
            tier("never", true, &[("example.com", UrlRule::Never)]),
            tier("invalid", true, &[("ftp://example.com", UrlRule::Domain)]),
            tier("domain", false, &[("other.example.com", UrlRule::Domain)]),
            tier(
                "start",
                false,
                &[("https://a.example.com/log", UrlRule::StartsWith)],
            ),
            tier(
                "host+exact",
                false,
                &[
                    ("a.example.com", UrlRule::Host),
                    ("https://a.example.com/login", UrlRule::Exact),
                ],
            ),
            tier("http", false, &[("https://a.example.com/", UrlRule::Host)]),
            trashed,
        ];
        let urls: Vec<Vec<ItemUrl>> = items
            .iter()
            .map(|t| t.urls.iter().map(ItemUrl::new).collect())
            .collect();
        for page in [
            "https://a.example.com/login",
            "http://a.example.com/login",
            "https://example.org/",
            "chrome://newtab",
        ] {
            let titles = |ranked: Vec<(&IndexTier, MatchKind)>| -> Vec<(String, MatchKind)> {
                ranked
                    .into_iter()
                    .map(|(t, k)| (t.title.clone(), k))
                    .collect()
            };
            let prepared = items.iter().zip(&urls).map(|(t, u)| (t, u.as_slice()));
            assert_eq!(
                titles(rank_prepared(page, prepared)),
                titles(rank(page, &items)),
                "{page}"
            );
        }
    }
}
