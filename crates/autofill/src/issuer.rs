//! Logins a one-time password setup link belongs to (`docs/product/mobile.md` § Autofill).

use rs_pass_model::{IndexTier, ItemType};

/// Active logins for an `otpauth://` label, best first: issuer and account match, issuer only,
/// account only; favorites first within a group, input order otherwise. The issuer matches a
/// login title or a website (`GitHub` ~ `github.com`, `example.com` ~ `www.example.com`); the
/// account matches the username, case-insensitive.
#[must_use]
pub fn rank_for_code<'a>(
    issuer: Option<&str>,
    account: Option<&str>,
    items: &'a [IndexTier],
) -> Vec<&'a IndexTier> {
    let issuer = issuer.map(Issuer::new).filter(|i| !i.name.is_empty());
    let account = account.map(str::trim).filter(|a| !a.is_empty());
    let mut ranked: Vec<_> = items
        .iter()
        .filter(|item| item.item_type == ItemType::Login && item.deleted_at.is_none())
        .filter_map(|item| {
            let by_issuer = issuer.as_ref().is_some_and(|i| i.matches(item));
            let by_account = account.is_some_and(|a| {
                item.username
                    .as_deref()
                    .is_some_and(|u| u.trim().eq_ignore_ascii_case(a))
            });
            let group = match (by_issuer, by_account) {
                (true, true) => 0,
                (true, false) => 1,
                (false, true) => 2,
                (false, false) => return None,
            };
            Some((item, group))
        })
        .collect();
    ranked.sort_by_key(|(item, group)| (*group, !item.favorite));
    ranked.into_iter().map(|(item, _)| item).collect()
}

struct Issuer {
    /// Lowercase letters and digits only.
    name: String,
    /// Registrable domain if the issuer is a domain name.
    domain: Option<String>,
}

impl Issuer {
    fn new(raw: &str) -> Self {
        let lower = raw.trim().trim_end_matches('.').to_lowercase();
        let domain = (lower.contains('.') && !lower.contains(char::is_whitespace))
            .then(|| psl::domain_str(&lower).map(str::to_owned))
            .flatten();
        Self {
            name: letters(&lower),
            domain,
        }
    }

    fn matches(&self, item: &IndexTier) -> bool {
        letters(&item.title) == self.name
            || item.urls.iter().any(|u| {
                crate::parse_item(&u.url)
                    .and_then(|url| {
                        url.host_str()
                            .map(|h| h.trim_end_matches('.').to_lowercase())
                    })
                    .and_then(|host| psl::domain_str(&host).map(str::to_owned))
                    .is_some_and(|site| self.matches_site(&site))
            })
    }

    /// `site`: registrable domain of a login website.
    fn matches_site(&self, site: &str) -> bool {
        if let Some(domain) = &self.domain {
            return domain == site;
        }
        // `github.com` → `github`; `example.co.uk` → `example`.
        let label = site.split('.').next().unwrap_or_default();
        letters(label) == self.name
    }
}

fn letters(s: &str) -> String {
    s.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

#[cfg(test)]
mod tests {
    use rs_pass_model::{ItemId, UrlMatch, UrlRule};

    use super::*;

    fn login(title: &str, url: &str, username: &str) -> IndexTier {
        IndexTier {
            id: ItemId::new_random(),
            item_type: ItemType::Login,
            title: title.into(),
            favorite: false,
            tags: Vec::new(),
            urls: vec![UrlMatch {
                url: url.into(),
                rule: UrlRule::Domain,
            }],
            username: Some(username.into()),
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

    fn titles(found: &[&IndexTier]) -> Vec<String> {
        found.iter().map(|t| t.title.clone()).collect()
    }

    #[test]
    fn setup_link_offers_the_site_login_with_that_account_first() {
        let items = [
            login("Mail", "https://mail.example.org", "alice@example.com"),
            login("Work code host", "https://github.com", "bob"),
            login(
                "GH personal",
                "https://github.com/login",
                "Alice@example.com",
            ),
            login("Unrelated", "https://example.net", "carol"),
        ];
        let found = rank_for_code(Some("GitHub"), Some("alice@example.com"), &items);
        assert_eq!(titles(&found), ["GH personal", "Work code host", "Mail"]);
    }

    #[test]
    fn domain_issuer_matches_by_registrable_domain_not_by_label() {
        let items = [
            login("Shop", "https://www.example.co.uk/account", "a"),
            login("Other shop", "https://example.com", "a"),
        ];
        let found = rank_for_code(Some("example.co.uk"), None, &items);
        assert_eq!(titles(&found), ["Shop"]);
    }
}
