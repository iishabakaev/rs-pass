//! Passwordless sign-in domains from Passkey Directory (see third-party notices).
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use rs_pass_model::{Item, ItemId, ItemKind, UrlMatch, UrlRule};
use url::Url;

fn listed(host: &str) -> bool {
    static DOMAINS: OnceLock<HashSet<&'static str>> = OnceLock::new();
    let domains = DOMAINS.get_or_init(|| {
        include_str!("../data/passkey_domains.txt")
            .lines()
            .collect()
    });
    let site = host.strip_prefix("www.").unwrap_or(host);
    domains.contains(host) || domains.contains(site) || host == "accounts.google.com"
}

fn host(target: &UrlMatch) -> Option<String> {
    if matches!(target.rule, UrlRule::Regex | UrlRule::Never) {
        return None;
    }
    let raw = target.url.trim();
    if raw.starts_with('/') || raw.contains('\\') || raw.chars().any(char::is_control) {
        return None;
    }
    let url = if raw.contains("://") {
        Url::parse(raw).ok()?
    } else {
        Url::parse(&format!("https://{raw}")).ok()?
    };
    if url.scheme() != "https"
        || url.port().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return None;
    }
    let host = url.domain()?.trim_end_matches('.');
    listed(host).then(|| host.to_owned())
}

pub(crate) fn find(items: &[Item]) -> (Vec<ItemId>, Vec<ItemId>) {
    let mut accounts = HashMap::<_, Vec<&str>>::new();
    for item in items.iter().filter(|i| i.deleted_at.is_none()) {
        if let ItemKind::Login(login) = &item.kind {
            for passkey in &login.passkeys {
                let username = passkey.user_name.trim();
                if !username.is_empty() {
                    accounts
                        .entry((item.vault_id, username.to_ascii_lowercase()))
                        .or_default()
                        .push(&passkey.rp_id);
                }
            }
        }
    }
    let mut visible = Vec::new();
    let mut hidden = Vec::new();
    for (item, _) in crate::passwords(items) {
        let ItemKind::Login(login) = &item.kind else {
            continue;
        };
        let username = login
            .username
            .as_deref()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        let separate = accounts.get(&(item.vault_id, username));
        let eligible = login.urls.iter().filter_map(host).any(|host| {
            let mut keys = login
                .passkeys
                .iter()
                .map(|p| p.rp_id.as_str())
                .chain(separate.into_iter().flatten().copied());
            !keys.any(|rp| rs_pass_autofill::rp_id_valid_for(&host, rp))
        });
        if eligible {
            if login.hide_passkey_upgrade {
                hidden.push(item.id);
            } else {
                visible.push(item.id);
            }
        }
    }
    (visible, hidden)
}
