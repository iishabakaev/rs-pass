use url::{Host, Url};

/// A site whose icon may be fetched: an `https` URL with a public, registrable domain name.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Site {
    host: String,
}

impl Site {
    /// `None` for anything but `https://<public domain>`: IP addresses, `localhost`, single
    /// labels, private suffixes the PSL does not know, other schemes.
    #[must_use]
    pub fn from_url(url: &str) -> Option<Self> {
        let parsed = Url::parse(url.trim()).ok()?;
        if parsed.scheme() != "https" {
            return None;
        }
        let Some(Host::Domain(host)) = parsed.host() else {
            return None;
        };
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        registrable(&host)?;
        Some(Self { host })
    }

    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Registrable domain (`example.co.uk` for `www.example.co.uk`).
    #[must_use]
    pub fn domain(&self) -> &str {
        registrable(&self.host).unwrap_or(&self.host)
    }
}

/// Registrable domain of `host` under a known public suffix.
pub(crate) fn registrable(host: &str) -> Option<&str> {
    let domain = psl::domain(host.as_bytes())?;
    if !domain.suffix().is_known() {
        return None;
    }
    let len = domain.as_bytes().len();
    host.get(host.len() - len..)
}

#[cfg(test)]
mod tests {
    use super::Site;

    #[test]
    fn only_https_public_domains() {
        let site = Site::from_url("https://WWW.Example.co.uk./login?x=1").expect("site");
        assert_eq!(
            (site.host(), site.domain()),
            ("www.example.co.uk", "example.co.uk")
        );
        for url in [
            "http://example.com",
            "https://192.168.1.1",
            "https://[::1]/",
            "https://localhost/",
            "https://router/",
            "https://co.uk/",
            "https://intranet.corp/",
            "ftp://example.com",
            "^https://.*\\.example\\.com",
        ] {
            assert!(Site::from_url(url).is_none(), "{url}");
        }
    }
}
