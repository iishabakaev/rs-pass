//! Requesting page origin and the RP ID it may use.

use serde::Deserialize;
use url::Url;

use crate::{Error, Result};

/// Web origin (scheme, host, port) of the page making the request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    serialized: String,
    host: String,
    top: Option<String>,
}

impl Origin {
    /// Bind browser-verified cross-origin ancestry into the bytes signed by the authenticator.
    ///
    /// # Errors
    /// Returns an error for an insecure or malformed embedding URL.
    pub fn with_top_origin(mut self, top: &str) -> Result<Self> {
        self.top = Some(origin_of(top)?.serialized);
        Ok(self)
    }

    pub(crate) fn top_origin(&self) -> Option<&str> {
        self.top.as_deref()
    }

    /// ASCII serialization, as in `clientDataJSON` (`https://example.com`, default port omitted).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.serialized
    }

    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }
}

/// Origin of the page at `url`. Only `https`, plus `http://localhost` and `http://127.0.0.1`
/// (any port) for development and tests, which browsers also treat as secure contexts.
///
/// # Errors
/// [`Error::Invalid`] if `url` does not parse; [`Error::InsecureOrigin`] for other schemes/hosts.
pub fn origin_of(url: &str) -> Result<Origin> {
    let url = Url::parse(url).map_err(|_| Error::Invalid("page url"))?;
    let host = url.host_str().ok_or(Error::InsecureOrigin)?;
    let secure = match url.scheme() {
        "https" => true,
        "http" => matches!(host, "localhost" | "127.0.0.1"),
        _ => false,
    };
    if !secure {
        return Err(Error::InsecureOrigin);
    }
    Ok(Origin {
        serialized: url.origin().ascii_serialization(),
        host: host.to_owned(),
        top: None,
    })
}

/// RP ID of creation (`rp.id`) or request (`rpId`) options, defaulting to the origin host,
/// checked against the origin. The caller uses it to pick the passkeys to pass in.
///
/// # Errors
/// [`Error::Invalid`] on malformed JSON; [`Error::UrlMismatch`] if not valid for `origin`.
pub fn rp_id_for(origin: &Origin, options_json: &str) -> Result<String> {
    #[derive(Deserialize)]
    struct Rp {
        id: Option<String>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Probe {
        rp: Option<Rp>,
        rp_id: Option<String>,
    }
    let probe: Probe = serde_json::from_str(options_json).map_err(|_| Error::Invalid("options"))?;
    let given = probe.rp.and_then(|rp| rp.id).or(probe.rp_id);
    resolve_rp_id(origin, given.as_deref())
}

/// Checks a bare `rp_id` (e.g. of `passkey_list`) against the page origin, with the same rules
/// as [`crate::create`] and [`crate::get`].
///
/// # Errors
/// [`Error::UrlMismatch`] if `rp_id` is not valid for `origin`.
pub fn check_rp_id(origin: &Origin, rp_id: &str) -> Result<()> {
    resolve_rp_id(origin, Some(rp_id)).map(drop)
}

pub(crate) fn resolve_rp_id(origin: &Origin, given: Option<&str>) -> Result<String> {
    let rp_id = given.unwrap_or(&origin.host);
    if rs_pass_autofill::rp_id_valid_for(&origin.host, rp_id) {
        Ok(rp_id.to_owned())
    } else {
        Err(Error::UrlMismatch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_secure_origins_are_accepted() -> Result<()> {
        let o = origin_of("https://Login.Example.com:443/path?q#f")?;
        assert_eq!(
            (o.as_str(), o.host()),
            ("https://login.example.com", "login.example.com")
        );
        assert_eq!(
            origin_of("https://example.com:8443/")?.as_str(),
            "https://example.com:8443"
        );
        assert_eq!(
            origin_of("http://localhost:3000/")?.as_str(),
            "http://localhost:3000"
        );
        assert_eq!(origin_of("http://127.0.0.1:8080/")?.host(), "127.0.0.1");
        for url in [
            "http://example.com/",
            "http://10.0.0.1/",
            "http://app.localhost/",
            "ftp://example.com/",
            "file:///etc/passwd",
            "data:text/html,x",
        ] {
            assert!(
                matches!(origin_of(url), Err(Error::InsecureOrigin)),
                "{url}"
            );
        }
        assert!(matches!(origin_of("not a url"), Err(Error::Invalid(_))));
        Ok(())
    }

    #[test]
    fn rp_id_defaults_to_host_and_is_checked() -> Result<()> {
        let o = origin_of("https://login.example.com/")?;
        assert_eq!(
            rp_id_for(&o, r#"{"rp":{"name":"x"}}"#)?,
            "login.example.com"
        );
        assert_eq!(
            rp_id_for(&o, r#"{"rp":{"id":"example.com","name":"x"}}"#)?,
            "example.com"
        );
        assert_eq!(rp_id_for(&o, r#"{"rpId":"example.com"}"#)?, "example.com");
        check_rp_id(&o, "example.com")?;
        assert!(matches!(
            check_rp_id(&o, "github.io"),
            Err(Error::UrlMismatch)
        ));
        assert!(matches!(
            rp_id_for(&o, r#"{"rpId":"com"}"#),
            Err(Error::UrlMismatch)
        ));
        assert!(matches!(
            rp_id_for(&o, r#"{"rpId":"evil.com"}"#),
            Err(Error::UrlMismatch)
        ));
        assert!(matches!(rp_id_for(&o, "[1]"), Err(Error::Invalid(_))));
        Ok(())
    }
}
