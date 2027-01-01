use rs_pass_model::{UrlMatch, UrlRule};
use url::Url;

use crate::{MatchKind, Page, host_name, parse_item};

/// A web login may be suggested across a domain, but replacing its password
/// requires a matching host and port or another explicit URL rule.
#[must_use]
pub fn matches_password_update(page: &str, urls: &[UrlMatch]) -> bool {
    let Some(page) = Page::parse(page) else {
        return false;
    };
    urls.iter().any(|item| {
        if item.rule != UrlRule::Domain {
            return page.match_item(item).is_some();
        }
        let Some(saved) = parse_item(&item.url) else {
            return false;
        };
        match page.match_parsed(item.rule, &saved) {
            Some(MatchKind::Domain) => www_alias(&page.url, &saved),
            Some(_) => true,
            None => false,
        }
    })
}

fn www_alias(page: &Url, saved: &Url) -> bool {
    let is_www_of = |host: &str, base: &str| {
        host.strip_prefix("www.") == Some(base) && psl::domain_str(base) == Some(base)
    };
    let (a, b) = (host_name(page), host_name(saved));
    page.port() == saved.port() && (is_www_of(a, b) || is_www_of(b, a))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_base_domain_and_its_www_alias_share_password_updates() {
        let domain = |url: &str| UrlMatch {
            url: url.into(),
            rule: UrlRule::Domain,
        };
        let saved = [domain("www.example.co.uk")];
        assert!(matches_password_update(
            "https://example.co.uk/login",
            &saved
        ));
        for page in [
            "https://other.example.co.uk",
            "https://example.co.uk:8443",
            "https://www.example.co.uk:8443",
            "http://example.co.uk",
        ] {
            assert!(!matches_password_update(page, &saved), "{page}");
        }
        assert!(!matches_password_update(
            "https://www.admin.example.co.uk",
            &[domain("admin.example.co.uk")],
        ));
    }
}
