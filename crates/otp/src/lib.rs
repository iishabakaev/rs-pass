//! One-time codes from `otpauth://` URIs (TOTP, HOTP, Steam) via `totp-rs`.

use rs_pass_model::{SecretText, Totp};
use secrecy::SecretString;
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// URI rejected. Reason names the problem, never the secret.
    #[error("invalid otpauth URI")]
    InvalidUri,
    #[error("invalid TOTP secret: expected base32")]
    InvalidSecret,
    /// No readable QR code holding an `otpauth://` URI (or not a PNG image).
    #[error("no QR code with an otpauth URI in the image")]
    NoQrCode,
    #[error("HOTP requires explicit consumption; use hotp --consume")]
    HotpRequiresConsumption,
    #[error("HOTP counter exhausted")]
    CounterExhausted,
}

pub type Result<T, E = Error> = core::result::Result<T, E>;

mod hotp;
mod operation_log;

pub use hotp::{HotpCode, hotp_next, hotp_next_with_floor, hotp_position, is_hotp};

#[cfg(feature = "qr")]
mod qr;
#[cfg(feature = "qr")]
pub use qr::{uri_from_qr_png, uri_from_qr_text};

/// Current code and seconds until it changes.
#[derive(Debug)]
pub struct Code {
    pub value: SecretString,
    pub remaining_secs: u64,
}

fn load(uri: &SecretText) -> Result<totp_rs::Totp> {
    // Non-compliant variant: real issuers use 80-bit secrets; we generate, not verify.
    totp_rs::Totp::from_url_unchecked(uri.expose()).map_err(|_| Error::InvalidUri)
}

/// Label account when none is given; an otpauth URI requires one.
const DEFAULT_ACCOUNT: &str = "rs-pass";

/// Accepts an `otpauth://` URI (returned trimmed, otherwise unchanged) or a bare base32
/// secret (whitespace, `-` and `=` padding ignored, any case), which becomes a default
/// TOTP URI (SHA-1, 6 digits, 30 s) labelled with `issuer` and `account` (`:`, the label
/// separator, becomes a space).
///
/// # Errors
/// [`Error::InvalidUri`] or [`Error::InvalidSecret`] if no code can be generated from the
/// input.
pub fn normalize(
    input: &SecretText,
    issuer: Option<&str>,
    account: Option<&str>,
) -> Result<SecretText> {
    operation_log::run("normalize", || {
        let raw = input.expose().trim();
        let uri = if raw.starts_with("otpauth://") {
            SecretText::from(raw.to_owned())
        } else {
            from_secret(raw, issuer, account)?
        };
        if hotp::load(&uri)?.is_none() {
            code(&uri, 0)?;
        }
        Ok(uri)
    })
}

fn from_secret(raw: &str, issuer: Option<&str>, account: Option<&str>) -> Result<SecretText> {
    let (issuer, account) = (label(issuer), label(account));
    let base32: Zeroizing<String> = Zeroizing::new(
        raw.chars()
            .filter(|c| !c.is_whitespace() && !matches!(c, '-' | '='))
            .map(|c| c.to_ascii_uppercase())
            .collect(),
    );
    if base32.is_empty() {
        return Err(Error::InvalidSecret);
    }
    let secret =
        totp_rs::Secret::try_from_base32(base32.as_str()).map_err(|_| Error::InvalidSecret)?;
    // Non-compliant build: real issuers use 80-bit secrets.
    let totp = totp_rs::Builder::new()
        .with_secret(secret)
        .with_issuer(issuer)
        .with_account_name(account.unwrap_or_else(|| DEFAULT_ACCOUNT.to_owned()))
        .build_noncompliant();
    totp.to_url()
        .map(SecretText::from)
        .map_err(|_| Error::InvalidSecret)
}

fn label(value: Option<&str>) -> Option<String> {
    value
        .map(|v| v.replace(':', " ").trim().to_owned())
        .filter(|v| !v.is_empty())
}

/// Parse a TOTP, HOTP or Steam URI into a standalone item payload without consuming a code.
///
/// # Errors
/// [`Error::InvalidUri`] if the URI is malformed or has no secret.
pub fn parse_uri(uri: SecretText) -> Result<Totp> {
    operation_log::run("parse_uri", || {
        let parsed = match hotp::load(&uri)? {
            Some(hotp) => hotp.generator,
            None => load(&uri)?,
        };
        let account = Some(parsed.account_name().to_owned()).filter(|a| !a.is_empty());
        Ok(Totp {
            issuer: parsed.issuer().map(str::to_owned),
            account,
            uri,
        })
    })
}

/// Whether the URI can provide a time-based code. Does not generate a code or read a counter.
#[must_use]
pub fn is_time_based(uri: &SecretText) -> bool {
    matches!(hotp::load(uri), Ok(None)) && load(uri).is_ok()
}

/// Code for `uri` at `unix_secs`.
///
/// # Errors
/// [`Error::InvalidUri`] if the stored URI no longer parses;
/// [`Error::HotpRequiresConsumption`] for HOTP, which has no time-based current code.
pub fn code(uri: &SecretText, unix_secs: u64) -> Result<Code> {
    if hotp::load(uri)?.is_some() {
        return Err(Error::HotpRequiresConsumption);
    }
    let totp = load(uri)?;
    Ok(Code {
        value: SecretString::from(totp.generate(unix_secs).to_string()),
        remaining_secs: totp.next_step(unix_secs).saturating_sub(unix_secs),
    })
}

#[cfg(test)]
mod tests {
    use secrecy::ExposeSecret;

    use super::*;

    fn uri(s: &str) -> SecretText {
        SecretText::from(s.to_owned())
    }

    // RFC 6238 Appendix B, SHA1, 8 digits, T = 59.
    const RFC: &str =
        "otpauth://totp/ACME:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&issuer=ACME";

    #[test]
    fn rfc6238_vector() -> Result<()> {
        let code = code(&uri(RFC), 59)?;
        assert_eq!(code.value.expose_secret(), "94287082");
        assert_eq!(code.remaining_secs, 1);
        Ok(())
    }

    #[test]
    fn parse_extracts_issuer_and_account() -> Result<()> {
        let totp = parse_uri(uri(RFC))?;
        assert_eq!(totp.issuer.as_deref(), Some("ACME"));
        assert_eq!(totp.account.as_deref(), Some("alice"));
        Ok(())
    }

    const RFC_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    #[test]
    fn bare_secret_yields_rfc6238_code() -> Result<()> {
        let uri = normalize(&uri(RFC_SECRET), None, None)?;
        // 6-digit default: the RFC's 8-digit 94287082 truncated.
        assert_eq!(code(&uri, 59)?.value.expose_secret(), "287082");
        Ok(())
    }

    #[test]
    fn bare_secret_ignores_case_spaces_dashes_and_padding() -> Result<()> {
        let plain = normalize(&uri("JBSWY3DPEHPK3PXP"), None, None)?;
        for messy in [
            "jbsw y3dp ehpk 3pxp",
            "JBSW-Y3DP-EHPK-3PXP",
            "jbswy3dpehpk3pxp====",
        ] {
            assert_eq!(normalize(&uri(messy), None, None)?.expose(), plain.expose());
        }
        Ok(())
    }

    #[test]
    fn bare_secret_label_is_percent_encoded_and_parses_back() -> Result<()> {
        let normalized = normalize(&uri(RFC_SECRET), Some("ACME Inc"), Some("alice@x.io"))?;
        assert!(!normalized.expose().contains(' '));
        let totp = parse_uri(normalized)?;
        assert_eq!(totp.issuer.as_deref(), Some("ACME Inc"));
        assert_eq!(totp.account.as_deref(), Some("alice@x.io"));
        Ok(())
    }

    #[test]
    fn colon_in_label_does_not_split_it() -> Result<()> {
        let totp = parse_uri(normalize(&uri(RFC_SECRET), Some("A:B"), Some("x:y"))?)?;
        assert_eq!(totp.issuer.as_deref(), Some("A B"));
        assert_eq!(totp.account.as_deref(), Some("x y"));
        Ok(())
    }

    #[test]
    fn otpauth_uri_is_kept_as_given() -> Result<()> {
        assert_eq!(
            normalize(&uri(&format!(" {RFC} ")), None, None)?.expose(),
            RFC
        );
        Ok(())
    }

    #[test]
    fn rejects_non_base32() {
        assert!(matches!(
            normalize(&uri("not base32!"), None, None),
            Err(Error::InvalidSecret)
        ));
        assert!(matches!(
            normalize(&uri(""), None, None),
            Err(Error::InvalidSecret)
        ));
        assert!(normalize(&uri("otpauth://totp/x?secret=NOT*BASE32"), None, None).is_err());
    }

    #[test]
    fn rejects_non_otpauth() {
        assert!(parse_uri(uri("https://example.com")).is_err());
    }
}
