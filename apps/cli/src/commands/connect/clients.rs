//! Client tokens: kept as SHA-256 only, compared in constant time; optional vault allow-list.

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context as _, bail};
use axum::http::HeaderMap;
use axum::http::header::AUTHORIZATION;
use rs_pass_model::VaultId;
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use crate::commands::service::resolve;

/// Shorter tokens are refused: they could be guessed through the API.
const MIN_TOKEN_LEN: usize = 16;

#[derive(Debug)]
pub(super) struct Client {
    /// `line-<n>` of the tokens file; logged instead of the token.
    pub(super) label: String,
    hash: [u8; 32],
    /// `None` = every vault of the service account.
    vaults: Option<Vec<VaultId>>,
}

impl Client {
    pub(super) fn allows(&self, vault: VaultId) -> bool {
        self.vaults
            .as_ref()
            .is_none_or(|list| list.contains(&vault))
    }
}

#[derive(Debug)]
pub(super) struct Clients(Vec<Arc<Client>>);

impl Clients {
    /// # Errors
    /// Unreadable file, a malformed line, a vault the service account lacks, or no token.
    pub(super) fn load(path: &Path, known: &[VaultId]) -> anyhow::Result<Self> {
        let text = Zeroizing::new(
            std::fs::read_to_string(path)
                .with_context(|| format!("cannot read {}", path.display()))?,
        );
        Self::parse(&text, known).with_context(|| format!("client tokens {}", path.display()))
    }

    fn parse(text: &str, known: &[VaultId]) -> anyhow::Result<Self> {
        let mut clients = Vec::new();
        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let label = format!("line-{}", index + 1);
            let mut words = line.split_whitespace();
            let token = words.next().unwrap_or_default();
            if token.len() < MIN_TOKEN_LEN {
                bail!("{label}: token shorter than {MIN_TOKEN_LEN} characters");
            }
            let vaults = words
                .next()
                .map(|list| allow_list(list, known, &label))
                .transpose()?;
            if words.next().is_some() {
                bail!("{label}: expected `<token> [<vault>,...]`");
            }
            clients.push(Arc::new(Client {
                label,
                hash: Sha256::digest(token.as_bytes()).into(),
                vaults,
            }));
        }
        if clients.is_empty() {
            bail!("no client token");
        }
        Ok(Self(clients))
    }

    /// Client of a `Authorization: Bearer <token>` header.
    pub(super) fn authenticate(&self, headers: &HeaderMap) -> Option<Arc<Client>> {
        let value = headers.get(AUTHORIZATION)?.to_str().ok()?;
        let (scheme, token) = value.split_once(' ')?;
        if !scheme.eq_ignore_ascii_case("bearer") {
            return None;
        }
        let hash: [u8; 32] = Sha256::digest(token.trim().as_bytes()).into();
        let mut found = None;
        for client in &self.0 {
            if bool::from(client.hash.as_slice().ct_eq(hash.as_slice())) {
                found = Some(Arc::clone(client));
            }
        }
        found
    }
}

fn allow_list(list: &str, known: &[VaultId], label: &str) -> anyhow::Result<Vec<VaultId>> {
    list.split(',')
        .filter(|entry| !entry.trim().is_empty())
        .map(|entry| {
            resolve::vault(known, entry).with_context(|| {
                format!("{label}: the service account has no single vault matching {entry:?}")
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    const A: &str = "aaaa0000-0000-4000-8000-000000000000";
    const B: &str = "bbbb0000-0000-4000-8000-000000000000";

    fn bearer(token: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        let value = HeaderValue::from_str(&format!("Bearer {token}")).expect("header");
        headers.insert(AUTHORIZATION, value);
        headers
    }

    #[test]
    fn tokens_match_by_hash_with_allow_lists() {
        let known: Vec<VaultId> = [A, B].iter().map(|v| v.parse().expect("id")).collect();
        let text = "# comment\n\nall-vaults-token-0001\nonly-a-token-000002 aaaa\n";
        let clients = Clients::parse(text, &known).expect("valid");
        let all = clients
            .authenticate(&bearer("all-vaults-token-0001"))
            .expect("known");
        assert_eq!(all.label, "line-3");
        assert!(all.allows(known[1]));
        let only_a = clients
            .authenticate(&bearer("only-a-token-000002"))
            .expect("known");
        assert!(only_a.allows(known[0]) && !only_a.allows(known[1]));
        assert!(
            clients
                .authenticate(&bearer("unknown-token-00003"))
                .is_none()
        );
        assert!(clients.authenticate(&HeaderMap::new()).is_none());
    }

    #[test]
    fn refuses_empty_short_or_unknown_vault() {
        let known: Vec<VaultId> = vec![A.parse().expect("id")];
        assert!(Clients::parse("# only a comment\n", &known).is_err());
        assert!(Clients::parse("short\n", &known).is_err());
        assert!(Clients::parse("long-enough-token-0001 bbbb\n", &known).is_err());
    }
}
