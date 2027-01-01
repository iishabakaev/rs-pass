//! Normalize the TOTP notations of other managers to `otpauth://` URIs.

use rs_pass_model::SecretText;

/// `otpauth://` URI for `raw`: an `otpauth://` URI, a `steam://SECRET`, or a bare base32
/// secret. `None` if the result does not parse as an OTP URI.
pub(crate) fn to_uri(raw: &str, issuer: Option<&str>, account: Option<&str>) -> Option<SecretText> {
    let raw = raw.trim();
    let uri = if raw.starts_with("otpauth://") {
        raw.to_owned()
    } else if let Some(secret) = raw.strip_prefix("steam://") {
        format!(
            "otpauth://steam/Steam:{}?secret={}&issuer=Steam",
            encode(account.unwrap_or("")),
            base32(secret)?
        )
    } else {
        let label = match (issuer, account) {
            (Some(i), Some(a)) => format!("{}:{}", encode(i), encode(a)),
            (Some(i), None) => encode(i),
            (None, Some(a)) => encode(a),
            (None, None) => String::new(),
        };
        let mut uri = format!("otpauth://totp/{label}?secret={}", base32(raw)?);
        if let Some(i) = issuer {
            uri.push_str("&issuer=");
            uri.push_str(&encode(i));
        }
        uri
    };
    rs_pass_otp::parse_uri(SecretText::from(uri))
        .ok()
        .map(|t| t.uri)
}

fn base32(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let valid = !cleaned.is_empty()
        && cleaned
            .chars()
            .all(|c| matches!(c, 'A'..='Z' | '2'..='7' | '='));
    valid.then(|| cleaned.trim_end_matches('=').to_owned())
}

/// Percent-encode everything except RFC 3986 unreserved characters.
pub(crate) fn encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            for nibble in [b >> 4, b & 0x0f] {
                out.extend(char::from_digit(u32::from(nibble), 16).map(|c| c.to_ascii_uppercase()));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bare_secret_becomes_uri_with_label() {
        let uri = to_uri("jbsw y3dp ehpk 3pxp", Some("ACME Co"), Some("a@b.c"));
        assert_eq!(
            uri.as_ref().map(SecretText::expose),
            Some("otpauth://totp/ACME%20Co:a%40b.c?secret=JBSWY3DPEHPK3PXP&issuer=ACME%20Co")
        );
    }

    #[test]
    fn existing_uri_is_kept_and_garbage_rejected() {
        let raw = "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP";
        assert_eq!(
            to_uri(raw, None, None).as_ref().map(SecretText::expose),
            Some(raw)
        );
        assert!(to_uri("not a secret!", None, None).is_none());
    }

    #[test]
    fn steam_secret_maps_to_steam_uri() {
        let uri = to_uri("steam://JBSWY3DPEHPK3PXP", None, Some("gamer"));
        assert!(uri.is_some_and(|u| u.expose().starts_with("otpauth://steam/Steam:gamer?")));
    }
}
