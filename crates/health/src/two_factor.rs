//! Sites offering TOTP: bundled from 2fa.directory (MIT, `THIRD_PARTY_NOTICES.md`).

use std::collections::HashSet;
use std::sync::OnceLock;

use rs_pass_model::{Item, ItemId, ItemKind};

const LIST: &str = include_str!("../data/totp_domains.txt");

/// Second-level labels that are public suffixes under a ccTLD (`co.uk`, `com.au`).
const SHARED_SLD: [&str; 7] = ["co", "com", "org", "net", "gov", "ac", "edu"];

/// List domains plus their parent domains (`mail.google.com` also marks `google.com`),
/// stopping at public suffixes approximated by [`SHARED_SLD`].
fn domains() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| {
        let mut set = HashSet::new();
        for domain in LIST.lines().filter(|l| !l.is_empty()) {
            let mut d = domain;
            set.insert(d);
            while let Some((_, parent)) = d.split_once('.') {
                if !is_registrable(parent) {
                    break;
                }
                set.insert(parent);
                d = parent;
            }
        }
        set
    })
}

fn is_registrable(domain: &str) -> bool {
    let labels: Vec<&str> = domain.split('.').collect();
    match labels.as_slice() {
        [_, _, ..] if labels.len() > 2 => true,
        [sld, tld] => !(tld.len() == 2 && SHARED_SLD.contains(sld)),
        _ => false,
    }
}

fn host(url: &str) -> Option<String> {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = host
        .split(':')
        .next()?
        .trim_end_matches('.')
        .to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

/// `host` or any parent of it is a known TOTP site.
fn supports_totp(host: &str) -> bool {
    let set = domains();
    let mut d = host;
    loop {
        if set.contains(d) {
            return true;
        }
        match d.split_once('.') {
            Some((_, parent)) if parent.contains('.') => d = parent,
            _ => return false,
        }
    }
}

pub(crate) fn missing(items: &[Item]) -> Vec<ItemId> {
    items
        .iter()
        .filter(|i| i.deleted_at.is_none())
        .filter_map(|item| match &item.kind {
            ItemKind::Login(login) if login.totp.is_none() => login
                .urls
                .iter()
                .filter_map(|u| host(&u.url))
                .any(|h| supports_totp(&h))
                .then_some(item.id),
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subdomains_and_parents_match() {
        assert!(supports_totp("github.com"));
        assert!(supports_totp("gist.github.com"));
        assert!(supports_totp("accounts.google.com"));
        assert!(!supports_totp("co.uk"));
        assert!(!supports_totp("example.invalid"));
    }

    #[test]
    fn host_extraction() {
        assert_eq!(
            host("https://user@Mail.Example.com:8443/x?y").as_deref(),
            Some("mail.example.com")
        );
        assert_eq!(host("example.org").as_deref(), Some("example.org"));
    }
}
