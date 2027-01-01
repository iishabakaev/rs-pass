//! CXF `totp` credential ↔ `otpauth://totp` URI.

use credential_exchange_format::{B32, OTPHashAlgorithm, TotpCredential};
use rs_pass_model::{SecretText, Totp};
use url::Url;
use zeroize::Zeroizing;

use super::Reason;
use crate::totp::encode;

/// RFC 4226 code lengths; others break code generation.
const DIGITS: core::ops::RangeInclusive<u8> = 6..=8;

pub(super) fn to_model(t: &TotpCredential) -> Result<Totp, Reason> {
    let algorithm = match t.algorithm {
        OTPHashAlgorithm::Sha1 => "SHA1",
        OTPHashAlgorithm::Sha256 => "SHA256",
        OTPHashAlgorithm::Sha512 => "SHA512",
        _ => return Err("unknown TOTP algorithm"),
    };
    if !DIGITS.contains(&t.digits) || t.period == 0 || t.secret.as_ref().is_empty() {
        return Err("unsupported TOTP digits, period or empty secret");
    }
    let secret = Zeroizing::new(String::from(t.secret.clone()));
    let nonempty = |v: &Option<String>| {
        v.as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(encode)
    };
    let (issuer, account) = (nonempty(&t.issuer), nonempty(&t.username));
    let label = match (&issuer, &account) {
        (Some(i), Some(a)) => format!("{i}:{a}"),
        (Some(v), None) | (None, Some(v)) => v.clone(),
        (None, None) => String::new(),
    };
    let mut uri = format!(
        "otpauth://totp/{label}?secret={}&algorithm={algorithm}&digits={}&period={}",
        secret.as_str(),
        t.digits,
        t.period
    );
    if let Some(i) = issuer {
        uri.push_str("&issuer=");
        uri.push_str(&i);
    }
    rs_pass_otp::parse_uri(SecretText::from(uri)).map_err(|_| "invalid TOTP parameters")
}

pub(super) fn to_cxf(uri: &SecretText) -> Result<TotpCredential, Reason> {
    let url = Url::parse(uri.expose()).map_err(|_| "unreadable otpauth URI")?;
    if url.scheme() != "otpauth" || url.host_str() != Some("totp") {
        return Err("only TOTP fits CXF (no HOTP or Steam codes)");
    }
    let mut out = TotpCredential {
        secret: B32::from(Vec::new()),
        period: 30,
        digits: 6,
        username: None,
        algorithm: OTPHashAlgorithm::Sha1,
        issuer: None,
    };
    for (name, value) in url.query_pairs() {
        match name.as_ref() {
            "secret" => {
                out.secret =
                    B32::try_from(value.as_ref()).map_err(|_| "TOTP secret is not base32")?;
            }
            "algorithm" => out.algorithm = algorithm(&value)?,
            "digits" => out.digits = value.parse().map_err(|_| "TOTP digits out of range")?,
            "period" => out.period = value.parse().map_err(|_| "TOTP period above 255 s")?,
            _ => {}
        }
    }
    if out.secret.as_ref().is_empty() {
        return Err("TOTP URI without secret");
    }
    let parsed = rs_pass_otp::parse_uri(uri.clone()).map_err(|_| "unreadable otpauth URI")?;
    out.issuer = parsed.issuer;
    out.username = parsed.account;
    Ok(out)
}

fn algorithm(value: &str) -> Result<OTPHashAlgorithm, Reason> {
    match value.to_ascii_uppercase().as_str() {
        "SHA1" => Ok(OTPHashAlgorithm::Sha1),
        "SHA256" => Ok(OTPHashAlgorithm::Sha256),
        "SHA512" => Ok(OTPHashAlgorithm::Sha512),
        _ => Err("unknown TOTP algorithm"),
    }
}
