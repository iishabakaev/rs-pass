//! Destination host from `session-bind` host key + `known_hosts` (`docs/product/ssh.md`).

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use ssh_key::known_hosts::{HostPatterns, KnownHosts, Marker};
use ssh_key::public::KeyData;

/// Does an item host pattern name the server with this host key?
pub trait HostLookup: Send + Sync + 'static {
    fn matches(&self, host_key: &KeyData, pattern: &str) -> bool;
}

struct Entry {
    names: HostPatterns,
    key: KeyData,
}

/// Parsed `~/.ssh/known_hosts` (CLI reads the file; this crate does no I/O).
/// Plain entries match item patterns by glob; hashed (`|1|`) entries only literal item hosts.
#[derive(Default)]
pub struct KnownHostsLookup {
    entries: Vec<Entry>,
}

impl core::fmt::Debug for KnownHostsLookup {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KnownHostsLookup")
            .field("entries", &self.entries.len())
            .finish()
    }
}

impl KnownHostsLookup {
    /// Malformed lines, `@revoked` and `@cert-authority` lines are skipped.
    #[must_use]
    pub fn parse(text: &str) -> Self {
        let entries = KnownHosts::new(text)
            .filter_map(Result::ok)
            .filter(|e| {
                e.marker()
                    .is_none_or(|m| !matches!(m, Marker::CertAuthority | Marker::Revoked))
            })
            .map(|e| Entry {
                names: e.host_patterns().clone(),
                key: e.public_key().key_data().clone(),
            })
            .collect();
        Self { entries }
    }
}

/// `[host]:port` → `host`.
fn bare_host(name: &str) -> &str {
    name.strip_prefix('[')
        .and_then(|r| r.split_once("]:"))
        .map_or(name, |(h, _)| h)
}

/// `*` and `?` wildcards, ASCII case-insensitive (host names).
pub(crate) fn glob(pattern: &str, name: &str) -> bool {
    let (p, n): (Vec<char>, Vec<char>) = (
        pattern.to_ascii_lowercase().chars().collect(),
        name.to_ascii_lowercase().chars().collect(),
    );
    let (mut pi, mut ni, mut star, mut mark) = (0, 0, None, 0);
    while ni < n.len() {
        match p.get(pi) {
            Some('*') => {
                star = Some(pi);
                mark = ni;
                pi += 1;
            }
            Some(c) if *c == '?' || Some(c) == n.get(ni) => {
                pi += 1;
                ni += 1;
            }
            _ => match star {
                Some(s) => {
                    pi = s + 1;
                    mark += 1;
                    ni = mark;
                }
                None => return false,
            },
        }
    }
    p.get(pi..)
        .is_some_and(|rest| rest.iter().all(|c| *c == '*'))
}

fn hashed_match(salt: &[u8], hash: &[u8; 20], host: &str) -> bool {
    let Ok(mut mac) = Hmac::<Sha1>::new_from_slice(salt) else {
        return false;
    };
    mac.update(host.as_bytes());
    mac.verify_slice(hash).is_ok()
}

impl HostLookup for KnownHostsLookup {
    fn matches(&self, host_key: &KeyData, pattern: &str) -> bool {
        let literal = !pattern.contains(['*', '?']);
        self.entries
            .iter()
            .filter(|e| &e.key == host_key)
            .any(|e| match &e.names {
                HostPatterns::Patterns(names) => names
                    .iter()
                    .filter(|n| !n.starts_with('!'))
                    .any(|n| glob(pattern, bare_host(n))),
                HostPatterns::HashedName { salt, hash } => {
                    literal && hashed_match(salt, hash, pattern)
                }
            })
    }
}

#[cfg(test)]
mod tests {
    use base64ct::{Base64, Encoding};

    use super::*;

    const ED: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

    fn key() -> KeyData {
        ssh_key::PublicKey::from_openssh(ED)
            .expect("test key")
            .key_data()
            .clone()
    }

    #[test]
    fn glob_matches_wildcards_case_insensitively() {
        assert!(glob("*.example.com", "git.Example.com"));
        assert!(glob("host?", "host1"));
        assert!(!glob("*.example.com", "example.com"));
        assert!(glob("github.com", "github.com"));
    }

    #[test]
    fn plain_and_hashed_entries_resolve() {
        // Hashed entry as OpenSSH writes it: `|1|base64(salt)|base64(HMAC-SHA1(salt, host))`.
        let mut mac = Hmac::<Sha1>::new_from_slice(b"salt").ok();
        if let Some(m) = mac.as_mut() {
            m.update(b"secret.example");
        }
        let hash = mac
            .map(|m| m.finalize().into_bytes().to_vec())
            .unwrap_or_default();
        let b64 = |b: &[u8]| Base64::encode_string(b);
        let text = format!(
            "[git.example.com]:2222,other {ED}\n|1|{}|{} {ED}\n",
            b64(b"salt"),
            b64(&hash)
        );
        let lookup = KnownHostsLookup::parse(&text);
        let key = key();
        assert!(lookup.matches(&key, "*.example.com"));
        assert!(lookup.matches(&key, "secret.example"));
        assert!(!lookup.matches(&key, "*.secret.example"));
        assert!(!lookup.matches(&key, "nope.org"));
    }
}
