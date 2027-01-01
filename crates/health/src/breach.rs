//! Breached passwords via HIBP Pwned Passwords range API (k-anonymity): only the first 5 hex
//! characters of each password's SHA-1 leave the device; responses are padded.

use std::collections::BTreeMap;

use rs_pass_model::{Finding, Item, ItemId};
use sha1::{Digest, Sha1};
use zeroize::Zeroizing;

use crate::{Error, Result, passwords};

const PREFIX_LEN: usize = 5;
const HASH_HEX_LEN: usize = 40;

/// Fetches `GET /range/{prefix}` (5 upper-case hex chars) and returns the body.
pub trait RangeSource {
    /// # Errors
    /// [`Error::Unavailable`] on network or HTTP failure.
    fn range(&self, prefix: &str) -> Result<String>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Breached {
    pub item: ItemId,
    /// Times the password appears in known breaches.
    pub count: u64,
}

fn sha1_hex(password: &str) -> Zeroizing<String> {
    let digest = Sha1::digest(password.as_bytes());
    let mut out = Zeroizing::new(String::with_capacity(HASH_HEX_LEN));
    for byte in digest {
        for nibble in [byte >> 4, byte & 0x0f] {
            out.extend(char::from_digit(u32::from(nibble), 16).map(|c| c.to_ascii_uppercase()));
        }
    }
    out
}

/// `SUFFIX:COUNT` lines; padding entries (count 0) dropped.
fn parse(body: &str) -> Result<BTreeMap<String, u64>> {
    let mut out = BTreeMap::new();
    for line in body.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let (suffix, count) = line.split_once(':').ok_or(Error::Response)?;
        let count: u64 = count.trim().parse().map_err(|_| Error::Response)?;
        if suffix.len() != HASH_HEX_LEN - PREFIX_LEN
            || !suffix.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(Error::Response);
        }
        if count > 0 {
            out.insert(suffix.to_ascii_uppercase(), count);
        }
    }
    Ok(out)
}

/// One request per distinct hash prefix. Offline or failing source → error, no partial result.
///
/// # Errors
/// [`Error::Unavailable`] from the source, [`Error::Response`] on a malformed body.
pub fn check_breaches(items: &[Item], source: &impl RangeSource) -> Result<Vec<Breached>> {
    crate::operation_log::run("check_breaches", || {
        let mut by_prefix: BTreeMap<String, Vec<(Zeroizing<String>, ItemId)>> = BTreeMap::new();
        // Dismissed ones are not even asked about.
        for (item, password) in
            passwords(items).filter(|(item, _)| !crate::is_dismissed(item, Finding::Breached))
        {
            let hash = sha1_hex(password.expose());
            let (prefix, suffix) = hash.split_at(PREFIX_LEN);
            by_prefix
                .entry(prefix.to_owned())
                .or_default()
                .push((Zeroizing::new(suffix.to_owned()), item.id));
        }
        let mut out = Vec::new();
        for (prefix, entries) in by_prefix {
            let known = parse(&source.range(&prefix)?)?;
            out.extend(entries.iter().filter_map(|(suffix, item)| {
                known.get(suffix.as_str()).map(|count| Breached {
                    item: *item,
                    count: *count,
                })
            }));
        }
        Ok(out)
    })
}

/// HTTPS client for `https://api.pwnedpasswords.com` (rustls), with `Add-Padding: true`.
#[cfg(feature = "hibp")]
#[derive(Debug, Clone)]
pub struct HibpClient {
    http: reqwest::blocking::Client,
    base: String,
}

#[cfg(feature = "hibp")]
impl HibpClient {
    /// # Errors
    /// [`Error::Unavailable`] if the TLS client cannot be built.
    pub fn new() -> Result<Self> {
        let tls = rs_pass_tls::public_web_client()
            .map_err(|_| Error::Unavailable("cannot build HTTPS client".to_owned()))?;
        let http = reqwest::blocking::Client::builder()
            .tls_backend_preconfigured(tls)
            .user_agent(concat!("rs-pass/", env!("CARGO_PKG_VERSION")))
            .timeout(std::time::Duration::from_secs(15))
            .https_only(true)
            .build()
            .map_err(|_| Error::Unavailable("cannot build HTTPS client".to_owned()))?;
        Ok(Self {
            http,
            base: "https://api.pwnedpasswords.com/range/".to_owned(),
        })
    }
}

#[cfg(feature = "hibp")]
impl RangeSource for HibpClient {
    fn range(&self, prefix: &str) -> Result<String> {
        let response = self
            .http
            .get(format!("{}{prefix}", self.base))
            .header("Add-Padding", "true")
            .send()
            .map_err(|e| {
                Error::Unavailable(
                    if e.is_timeout() {
                        "timeout"
                    } else {
                        "network error"
                    }
                    .to_owned(),
                )
            })?;
        let status = response.status();
        if !status.is_success() {
            return Err(Error::Unavailable(format!("HTTP {}", status.as_u16())));
        }
        response
            .text()
            .map_err(|_| Error::Unavailable("unreadable body".to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use rs_pass_model::{ItemKind, Login, SecretText, Timestamp, VaultId};

    use super::*;

    /// Serves canned bodies and records requested prefixes.
    struct Fake {
        bodies: BTreeMap<String, String>,
        asked: RefCell<Vec<String>>,
    }

    impl RangeSource for Fake {
        fn range(&self, prefix: &str) -> Result<String> {
            self.asked.borrow_mut().push(prefix.to_owned());
            self.bodies
                .get(prefix)
                .cloned()
                .ok_or_else(|| Error::Unavailable("offline".into()))
        }
    }

    fn login(password: &str) -> Item {
        Item {
            id: ItemId::new_random(),
            vault_id: VaultId::from_bytes([1; 16]),
            title: "x".into(),
            tags: Vec::new(),
            favorite: false,
            notes: None,
            custom: Vec::new(),
            created: Timestamp(0),
            modified: Timestamp(0),
            kind: ItemKind::Login(Login {
                password: Some(SecretText::from(password.to_owned())),
                ..Login::default()
            }),
            deleted_at: None,
            attachments: rs_pass_model::Attachments::default(),
        }
    }

    // SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
    const PASSWORD_BODY: &str = "0018A45C4D1DEF81644B54AB7F969B88D65:0\r\n\
        1E4C9B93F3F0682250B6CF8331B7EE68FD8:9659365\r\n\
        011053FD0102E94D6AE2F8B83D76FAF94F6:0\r\n";

    #[test]
    fn sha1_matches_known_vector() {
        assert_eq!(
            sha1_hex("password").as_str(),
            "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8"
        );
    }

    #[test]
    fn breached_password_found_and_padding_ignored() -> Result<()> {
        let items = [login("password"), login("password")];
        let fake = Fake {
            bodies: BTreeMap::from([("5BAA6".to_owned(), PASSWORD_BODY.to_owned())]),
            asked: RefCell::new(Vec::new()),
        };
        let hits = check_breaches(&items, &fake)?;
        assert_eq!(hits.len(), 2);
        assert!(hits.iter().all(|b| b.count == 9_659_365));
        assert_eq!(fake.asked.borrow().as_slice(), ["5BAA6"]);
        assert!(parse(PASSWORD_BODY)?.values().all(|c| *c > 0));
        Ok(())
    }

    #[test]
    fn only_prefix_is_sent() {
        let fake = Fake {
            bodies: BTreeMap::new(),
            asked: RefCell::new(Vec::new()),
        };
        assert!(check_breaches(&[login("password")], &fake).is_err());
        assert!(fake.asked.borrow().iter().all(|p| p.len() == PREFIX_LEN));
    }

    #[test]
    fn malformed_body_is_rejected() {
        assert!(parse("not a hash line").is_err());
        assert!(parse("ZZZ:1").is_err());
    }
}
