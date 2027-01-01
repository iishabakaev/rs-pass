//! Item URL rules vs page URL: `docs/tech/browser-extension.md` § URL matching.

mod app;
mod issuer;
mod password_update;
mod prepared;
mod rp_id;

pub use app::rank_app;
pub use issuer::rank_for_code;
pub use password_update::matches_password_update;
pub use prepared::{ItemUrl, rank_prepared};
pub use rp_id::rp_id_valid_for;

use regex::RegexBuilder;
use rs_pass_model::{IndexTier, UrlMatch, UrlRule};
use url::{Host, Url};

/// Compiled program and lazy DFA limits for item regexes (untrusted, synced input).
const REGEX_SIZE_LIMIT: usize = 1 << 20;

/// How an item URL relates to the page, best first.
///
/// For `Domain`/`Host`/`Exact` rules this is the tightest relation that holds within the rule:
/// a `Domain` item for `https://a.example.com/` reports `Host` on `https://a.example.com/x`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MatchKind {
    Exact,
    StartsWith,
    Host,
    Domain,
    Regex,
}

/// How `item_url` matches `page`, or `None`.
#[must_use]
pub fn match_url(page: &str, item_url: &UrlMatch) -> Option<MatchKind> {
    Page::parse(page)?.match_item(item_url)
}

/// Domain-only OS identities can express a website-wide login rule. Path, regex,
/// custom-port and app-package rules need the normal provider list and its full target.
#[must_use]
pub fn identity_domain(rule: &UrlMatch) -> Option<String> {
    if !matches!(rule.rule, UrlRule::Domain | UrlRule::Host) {
        return None;
    }
    let url = parse_item(&rule.url)?;
    if url.scheme() != "https"
        || url.port().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return None;
    }
    Some(url.domain()?.trim_end_matches('.').to_owned())
}

/// Scope of a base-domain login rule for authenticated website-to-app associations.
#[must_use]
pub fn web_credential_domain(origin: &str) -> Option<String> {
    let url = Url::parse(origin).ok()?;
    if url.scheme() != "https"
        || url.port().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return None;
    }
    psl::domain_str(url.domain()?.trim_end_matches('.')).map(str::to_owned)
}

/// Items matching `page` with their best kind, ordered exact, host, domain, regex; favorites
/// first within a kind, input order otherwise. Deleted (trashed) items are skipped.
#[must_use]
pub fn rank<'a>(page: &str, items: &'a [IndexTier]) -> Vec<(&'a IndexTier, MatchKind)> {
    let Some(page) = Page::parse(page) else {
        return Vec::new();
    };
    let mut ranked: Vec<_> = items
        .iter()
        .filter(|item| item.deleted_at.is_none())
        .filter_map(|item| {
            let best = item.urls.iter().filter_map(|u| page.match_item(u)).min()?;
            Some((item, best))
        })
        .collect();
    ranked.sort_by_key(|(item, kind)| (*kind, !item.favorite));
    ranked
}

struct Page {
    url: Url,
}

impl Page {
    fn parse(page: &str) -> Option<Self> {
        let url = Url::parse(page).ok()?;
        (matches!(url.scheme(), "http" | "https") && url.host().is_some()).then_some(Self { url })
    }

    fn match_item(&self, item: &UrlMatch) -> Option<MatchKind> {
        match item.rule {
            UrlRule::Never => None,
            UrlRule::Regex => self.match_regex(&item.url),
            rule => self.match_parsed(rule, &parse_item(&item.url)?),
        }
    }

    fn match_prepared(&self, item: &UrlMatch, parsed: &ItemUrl) -> Option<MatchKind> {
        match item.rule {
            UrlRule::Never => None,
            UrlRule::Regex => self.match_regex(&item.url),
            rule => self.match_parsed(rule, parsed.url()?),
        }
    }

    /// `item`: the parsed URL of a rule other than `Never` and `Regex`.
    fn match_parsed(&self, rule: UrlRule, item: &Url) -> Option<MatchKind> {
        let allowed = match rule {
            UrlRule::Never | UrlRule::Regex => return None,
            UrlRule::Exact => MatchKind::Exact,
            UrlRule::StartsWith => MatchKind::StartsWith,
            UrlRule::Host => MatchKind::Host,
            UrlRule::Domain => MatchKind::Domain,
        };
        // Downgrade guard; regex items are exempt (their pattern decides the scheme).
        if item.scheme() == "https" && self.url.scheme() == "http" {
            return None;
        }
        if allowed == MatchKind::StartsWith {
            // Prefix of the normalized URLs (no fragment), so `https://a.com/p` does not
            // cover `https://a.com.evil/`: the item URL always ends its host with `/`.
            let (page, prefix) = (
                &self.url[..url::Position::AfterQuery],
                &item[..url::Position::AfterQuery],
            );
            return if page == prefix {
                Some(MatchKind::Exact)
            } else {
                page.starts_with(prefix).then_some(MatchKind::StartsWith)
            };
        }
        let relation = if same_without_fragment(item, &self.url) {
            MatchKind::Exact
        } else if host_name(item) == host_name(&self.url) && item.port() == self.url.port() {
            MatchKind::Host
        } else if same_registrable_domain(item, &self.url) {
            MatchKind::Domain
        } else {
            return None;
        };
        (relation <= allowed).then_some(relation)
    }

    /// Whole-URL match against the normalized page URL. Invalid or oversized patterns match
    /// nothing.
    fn match_regex(&self, pattern: &str) -> Option<MatchKind> {
        // Valid on its own first, so `a)|(.*` cannot break out of the anchoring group.
        compile(pattern)?;
        let re = compile(&format!("^(?:{pattern})$"))?;
        re.is_match(self.url.as_str()).then_some(MatchKind::Regex)
    }
}

fn compile(pattern: &str) -> Option<regex::Regex> {
    RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_SIZE_LIMIT)
        .build()
        .ok()
}

/// Item URL as `http`/`https` with a host; no scheme reads as `https://`.
fn parse_item(raw: &str) -> Option<Url> {
    let raw = raw.trim();
    let lower = raw.get(..8).unwrap_or(raw).to_ascii_lowercase();
    let url = if lower.starts_with("http://") || lower.starts_with("https://") {
        Url::parse(raw).ok()?
    } else if raw.contains("://") {
        return None;
    } else {
        Url::parse(&format!("https://{raw}")).ok()?
    };
    url.host().is_some().then_some(url)
}

fn same_without_fragment(a: &Url, b: &Url) -> bool {
    a[..url::Position::AfterQuery] == b[..url::Position::AfterQuery]
}

fn host_name(url: &Url) -> &str {
    url.host_str().unwrap_or_default().trim_end_matches('.')
}

/// Same eTLD+1. IP addresses, single-label hosts and bare public suffixes compare as whole host.
fn same_registrable_domain(a: &Url, b: &Url) -> bool {
    let (Some(Host::Domain(_)), Some(Host::Domain(_))) = (a.host(), b.host()) else {
        return a.host() == b.host();
    };
    let (a, b) = (host_name(a), host_name(b));
    if a == b {
        return true;
    }
    if !a.contains('.') || !b.contains('.') {
        return false;
    }
    match (psl::domain_str(a), psl::domain_str(b)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use rs_pass_model::{ItemId, ItemType, Timestamp};

    use super::*;

    fn m(page: &str, url: &str, rule: UrlRule) -> Option<MatchKind> {
        match_url(
            page,
            &UrlMatch {
                url: url.into(),
                rule,
            },
        )
    }

    use MatchKind::{Domain, Exact, Host, Regex, StartsWith};
    use UrlRule as R;

    #[test]
    fn app_web_associations_use_the_login_rules_registrable_domain() {
        for (origin, expected) in [
            ("https://login.example.co.uk", Some("example.co.uk")),
            ("https://login.alice.github.io", Some("alice.github.io")),
            ("https://github.io", None),
            ("https://127.0.0.1", None),
            ("https://localhost", None),
            ("https://example.com:8443", None),
            ("http://example.com", None),
        ] {
            assert_eq!(web_credential_domain(origin).as_deref(), expected);
        }
    }

    #[test]
    fn domain_rule_matches_any_subdomain_of_registrable_domain() {
        assert_eq!(
            m("https://login.example.com/x", "www.example.com", R::Domain),
            Some(Domain)
        );
        assert_eq!(
            m("https://example.com/", "https://a.b.example.com", R::Domain),
            Some(Domain)
        );
        assert_eq!(m("https://example.org/", "example.com", R::Domain), None);
        assert_eq!(
            m("https://example.com.evil.net/", "example.com", R::Domain),
            None
        );
        assert_eq!(m("https://notexample.com/", "example.com", R::Domain), None);
    }

    #[test]
    fn domain_rule_reports_tightest_relation() {
        assert_eq!(
            m("https://example.com/", "example.com", R::Domain),
            Some(Exact)
        );
        assert_eq!(
            m("https://example.com/login", "example.com", R::Domain),
            Some(Host)
        );
        assert_eq!(
            m("https://example.com:8443/", "example.com", R::Domain),
            Some(Domain)
        );
    }

    #[test]
    fn multi_label_public_suffixes_are_respected() {
        assert_eq!(
            m("https://b.example.co.uk/", "a.example.co.uk", R::Domain),
            Some(Domain)
        );
        assert_eq!(m("https://other.co.uk/", "example.co.uk", R::Domain), None);
        // Private PSL section: each github.io site is its own registrable domain.
        assert_eq!(
            m("https://bob.github.io/", "alice.github.io", R::Domain),
            None
        );
        assert_eq!(
            m("https://x.alice.github.io/", "alice.github.io", R::Domain),
            Some(Domain)
        );
        // A bare public suffix only matches itself.
        assert_eq!(m("https://a.co.uk/", "co.uk", R::Domain), None);
    }

    #[test]
    fn ip_addresses_compare_as_whole_host() {
        assert_eq!(m("https://192.168.1.2/", "192.168.1.1", R::Domain), None);
        assert_eq!(
            m("https://10.0.0.1:8080/", "10.0.0.1", R::Domain),
            Some(Domain)
        );
        assert_eq!(m("https://10.0.0.1:8080/", "10.0.0.1", R::Host), None);
        assert_eq!(
            m("http://[::1]:3000/a", "http://[::1]:3000", R::Host),
            Some(Host)
        );
        assert_eq!(
            m("http://[::2]:3000/", "http://[::1]:3000", R::Domain),
            None
        );
    }

    #[test]
    fn single_label_hosts_compare_as_whole_host() {
        assert_eq!(
            m("http://localhost:4000/", "http://localhost:3000", R::Domain),
            Some(Domain)
        );
        assert_eq!(
            m("http://localhost:4000/", "http://localhost:3000", R::Host),
            None
        );
        assert_eq!(
            m("http://localhost:3000/a", "http://localhost:3000", R::Host),
            Some(Host)
        );
        assert_eq!(m("http://intranet/", "http://wiki", R::Domain), None);
        assert_eq!(
            m("http://wiki.intranet/", "http://intranet", R::Domain),
            None
        );
    }

    #[test]
    fn host_rule_needs_same_host_and_port() {
        assert_eq!(
            m("https://example.com/a?b", "https://example.com/c", R::Host),
            Some(Host)
        );
        assert_eq!(m("https://www.example.com/", "example.com", R::Host), None);
        assert_eq!(
            m("https://example.com:443/x", "example.com", R::Host),
            Some(Host)
        );
        assert_eq!(
            m("https://example.com:8443/", "example.com:8443", R::Host),
            Some(Exact)
        );
        assert_eq!(m("https://example.com/", "example.com:8443", R::Host), None);
        assert_eq!(
            m("https://EXAMPLE.com./x", "example.com", R::Host),
            Some(Host)
        );
    }

    #[test]
    fn exact_rule_ignores_fragment_only() {
        let item = "https://example.com/login?next=a";
        assert_eq!(
            m("https://example.com/login?next=a#top", item, R::Exact),
            Some(Exact)
        );
        assert_eq!(m("https://example.com/login?next=b", item, R::Exact), None);
        assert_eq!(m("https://example.com/login", item, R::Exact), None);
        assert_eq!(
            m("https://example.com", "example.com/", R::Exact),
            Some(Exact)
        );
    }

    #[test]
    fn https_item_never_matches_http_page() {
        assert_eq!(m("http://example.com/", "example.com", R::Domain), None);
        assert_eq!(
            m("http://example.com/", "https://example.com/", R::Exact),
            None
        );
        assert_eq!(
            m("https://example.com/", "http://example.com/", R::Host),
            Some(Host)
        );
        assert_eq!(
            m("https://a.example.com/", "HTTP://example.com", R::Domain),
            Some(Domain)
        );
    }

    #[test]
    fn non_http_pages_match_nothing() {
        for page in [
            "chrome://settings/passwords",
            "chrome-extension://abc/popup.html",
            "file:///etc/passwd",
            "data:text/html,<form>",
            "about:blank",
            "javascript:alert(1)",
            "ftp://example.com/",
            "not a url",
            "",
        ] {
            assert_eq!(m(page, ".*", R::Regex), None, "{page}");
            assert_eq!(m(page, "example.com", R::Domain), None, "{page}");
        }
    }

    #[test]
    fn invalid_punycode_page_matches_nothing() {
        let page = "https://xn--0.example.com/";
        assert_eq!(m(page, "example.com", R::Domain), None);
        assert_eq!(m(page, ".*", R::Regex), None);
    }

    #[test]
    fn non_http_item_urls_match_nothing() {
        for item in [
            "ftp://example.com",
            "androidapp://com.example",
            "",
            "   ",
            "https://",
        ] {
            assert_eq!(m("https://example.com/", item, R::Domain), None, "{item:?}");
        }
    }

    #[test]
    fn regex_matches_whole_normalized_url() {
        let page = "https://Example.com/login?x=1";
        assert_eq!(
            m(page, r"https://example\.com/login\?x=1", R::Regex),
            Some(Regex)
        );
        assert_eq!(m(page, r"https://example\.com/", R::Regex), None);
        assert_eq!(m(page, r"example\.com", R::Regex), None);
        assert_eq!(
            m(page, r"nomatch|https://example\.com/.*", R::Regex),
            Some(Regex)
        );
        assert_eq!(
            m("http://example.com/", r"https?://example\.com/", R::Regex),
            Some(Regex)
        );
    }

    #[test]
    fn invalid_or_oversized_regex_matches_nothing() {
        assert_eq!(m("https://example.com/", "(", R::Regex), None);
        assert_eq!(m("https://example.com/", "a)|(.*", R::Regex), None);
        assert_eq!(m("https://example.com/", ".*)|(?:", R::Regex), None);
        assert_eq!(
            m("https://example.com/", r"(\w{1000}){1000}", R::Regex),
            None
        );
    }

    pub(crate) fn tier(title: &str, favorite: bool, urls: &[(&str, UrlRule)]) -> IndexTier {
        IndexTier {
            id: ItemId::new_random(),
            item_type: ItemType::Login,
            title: title.into(),
            favorite,
            tags: Vec::new(),
            urls: urls
                .iter()
                .map(|(url, rule)| UrlMatch {
                    url: (*url).into(),
                    rule: *rule,
                })
                .collect(),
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

    #[test]
    fn rank_orders_by_kind_then_favorite_then_input() {
        let mut trashed = tier("trashed", true, &[("example.com", R::Domain)]);
        trashed.deleted_at = Some(Timestamp(1));
        let items = [
            tier("regex", true, &[(r"https://.*\.example\.com/.*", R::Regex)]),
            tier("domain", false, &[("other.example.com", R::Domain)]),
            tier("domain-fav", true, &[("example.com", R::Domain)]),
            tier(
                "host+exact",
                false,
                &[
                    ("a.example.com", R::Host),
                    ("https://a.example.com/login", R::Exact),
                ],
            ),
            tier("other", true, &[("example.org", R::Domain)]),
            tier("domain-2", false, &[("www.example.com", R::Domain)]),
            trashed,
        ];
        let ranked: Vec<_> = rank("https://a.example.com/login", &items)
            .into_iter()
            .map(|(item, kind)| (item.title.as_str(), kind))
            .collect();

        assert_eq!(
            ranked,
            [
                ("host+exact", Exact),
                ("domain-fav", Domain),
                ("domain", Domain),
                ("domain-2", Domain),
                ("regex", Regex),
            ]
        );
        assert_eq!(rank("chrome://newtab", &items).len(), 0);
    }

    #[test]
    fn starts_with_rule_matches_url_prefixes_only() {
        let item = "https://example.com/account";
        assert_eq!(
            m("https://example.com/account/login?x=1", item, R::StartsWith),
            Some(StartsWith)
        );
        assert_eq!(
            m("https://example.com/account", item, R::StartsWith),
            Some(Exact)
        );
        assert_eq!(m("https://example.com/other", item, R::StartsWith), None);
        assert_eq!(
            m("https://www.example.com/account", item, R::StartsWith),
            None
        );
        assert_eq!(m("http://example.com/account/x", item, R::StartsWith), None);
        // A bare host covers its whole site, but never a longer host.
        assert_eq!(
            m("https://example.com/x", "example.com", R::StartsWith),
            Some(StartsWith)
        );
        assert_eq!(
            m(
                "https://example.com.evil.net/",
                "example.com",
                R::StartsWith
            ),
            None
        );
        assert_eq!(
            m("https://example.com:8443/x", "example.com", R::StartsWith),
            None
        );
        // Fragments are ignored on both sides.
        assert_eq!(
            m(
                "https://example.com/account#top",
                "https://example.com/account#x",
                R::StartsWith
            ),
            Some(Exact)
        );
    }

    #[test]
    fn never_rule_matches_nothing_and_is_skipped_in_ranking() {
        let items = [
            tier("never", true, &[("example.com", R::Never)]),
            tier(
                "prefix",
                false,
                &[("https://example.com/log", R::StartsWith)],
            ),
            tier("host", false, &[("example.com", R::Host)]),
        ];
        let ranked: Vec<_> = rank("https://example.com/login", &items)
            .into_iter()
            .map(|(item, kind)| (item.title.as_str(), kind))
            .collect();
        assert_eq!(ranked, [("prefix", StartsWith), ("host", Host)]);
    }

    /// DNS label; `xn--` labels are left out: random ones are invalid punycode, so the URL does
    /// not parse and nothing matches (fails closed).
    fn label() -> impl Strategy<Value = String> {
        "[a-z][a-z0-9-]{0,10}[a-z0-9]".prop_filter("invalid punycode", |l| !l.starts_with("xn--"))
    }

    proptest! {
        #[test]
        fn subdomains_share_registrable_domain(
            a in label(), b in label(), path in "(/[a-z0-9]{0,8}){0,3}",
            base in prop::sample::select(vec!["example.com", "example.co.uk", "example.com.au", "alice.github.io"]),
        ) {
            let page = format!("https://{b}.{base}{path}");
            let kind = m(&page, &format!("{a}.{base}"), R::Domain);
            prop_assert!(kind.is_some_and(|k| k <= Domain), "{kind:?}");
            prop_assert_eq!(m(&page, &format!("{a}.{base}"), R::Host).is_some(), a == b);
            prop_assert_eq!(m(&page, &format!("{a}.other-{base}"), R::Domain), None);
        }

        #[test]
        fn http_pages_never_match_https_items(host in label(), rule in prop::sample::select(vec![R::Domain, R::Host, R::Exact, R::StartsWith])) {
            let page = format!("http://{host}.com/");
            prop_assert_eq!(m(&page, &format!("https://{host}.com/"), rule), None);
            prop_assert_eq!(m(&page, &format!("{host}.com"), rule), None);
            let http_item = format!("http://{host}.com/");
            prop_assert!(m(&page, &http_item, rule).is_some());
        }

        #[test]
        fn arbitrary_input_never_panics(page in ".{0,64}", url in ".{0,64}", rule in prop::sample::select(vec![R::Domain, R::Host, R::Exact, R::Regex, R::StartsWith, R::Never])) {
            let _ = m(&page, &url, rule);
        }
    }

    proptest! {
        #[test]
        fn never_rule_never_matches(page in ".{0,64}", url in ".{0,64}") {
            prop_assert_eq!(m(&page, &url, R::Never), None);
        }

        #[test]
        fn starts_with_match_is_a_prefix_of_the_page(
            host in label(), item_path in "(/[a-z0-9]{0,6}){0,2}", tail in "[a-z0-9/]{0,8}",
        ) {
            let item = format!("https://{host}.example{item_path}");
            let page = format!("{item}/{tail}");
            let kind = m(&page, &item, R::StartsWith);
            prop_assert!(matches!(kind, Some(Exact | StartsWith)), "{kind:?}");
            let other = format!("https://{host}x.example{item_path}{tail}");
            prop_assert_eq!(m(&other, &item, R::StartsWith), None);
        }
    }
}
