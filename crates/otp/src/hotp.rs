//! Counter-based codes. URI adaptation delegates HMAC and truncation to `totp-rs`.

use std::fmt::Write as _;
use std::ops::Range;

use rs_pass_model::SecretText;
use secrecy::SecretString;
use sha2::{Digest as _, Sha256};
use totp_rs::{Algorithm, Totp};
use zeroize::Zeroizing;

use crate::{Error, Result};

const PREFIX: &str = "otpauth://hotp/";

/// One counter's code; the caller must persist the next URI before releasing this value.
#[derive(Debug)]
pub struct HotpCode {
    pub value: SecretString,
    pub counter: u64,
}

pub(crate) struct Loaded {
    pub(crate) generator: Totp,
    counter: u64,
    counter_range: Range<usize>,
}

/// Classify a valid HOTP URI without generating a code or advancing its counter.
/// Non-HOTP inputs return `false`; this does not validate time-based OTP inputs.
///
/// # Errors
/// [`Error::InvalidUri`] if an HOTP URI has malformed or unsupported parameters.
pub fn is_hotp(uri: &SecretText) -> Result<bool> {
    load(uri).map(|loaded| loaded.is_some())
}

/// The decoded seed fingerprint and stored counter. Keep both in the secret tier.
///
/// # Errors
/// As [`is_hotp`].
pub fn hotp_position(uri: &SecretText) -> Result<Option<([u8; 32], u64)>> {
    Ok(load(uri)?.map(|loaded| (seed_fingerprint(&loaded), loaded.counter)))
}

fn seed_fingerprint(loaded: &Loaded) -> [u8; 32] {
    Sha256::digest(loaded.generator.secret().as_bytes()).into()
}

/// Prepare an RFC 4226 code and its next URI. Does not persist or consume anything itself.
/// The caller must atomically save the next URI before exposing the returned code.
///
/// # Errors
/// [`Error::InvalidUri`] for non-HOTP, malformed or unsupported parameters;
/// [`Error::CounterExhausted`] when the next counter cannot be represented.
pub fn hotp_next(uri: &SecretText) -> Result<(HotpCode, SecretText)> {
    hotp_next_with_floor(uri, |_| 0).map(|(code, uri, _)| (code, uri))
}

/// As [`hotp_next`], with a durable minimum selected by the decoded seed's fingerprint.
/// The fingerprint belongs in the item's encrypted state and must not be logged.
///
/// # Errors
/// As [`hotp_next`], including exhaustion at the supplied floor.
pub fn hotp_next_with_floor(
    uri: &SecretText,
    floor: impl FnOnce(&[u8; 32]) -> u64,
) -> Result<(HotpCode, SecretText, [u8; 32])> {
    let loaded = load(uri)?.ok_or(Error::InvalidUri)?;
    let seed = seed_fingerprint(&loaded);
    let counter = loaded.counter.max(floor(&seed));
    let next = counter.checked_add(1).ok_or(Error::CounterExhausted)?;
    let raw = uri.expose();
    let before = raw
        .get(..loaded.counter_range.start)
        .ok_or(Error::InvalidUri)?;
    let after = raw
        .get(loaded.counter_range.end..)
        .ok_or(Error::InvalidUri)?;
    let mut next_uri = Zeroizing::new(String::with_capacity(raw.len().saturating_add(20)));
    write!(&mut *next_uri, "{before}{next}{after}").map_err(|_| Error::InvalidUri)?;
    let mut text = Zeroizing::new(String::with_capacity(8));
    write!(&mut *text, "{}", loaded.generator.generate(counter)).map_err(|_| Error::InvalidUri)?;
    let code = HotpCode {
        value: SecretString::from(text.as_str()),
        counter,
    };
    // Borrowed conversions allocate exact-sized secrets; both spare-capacity source
    // buffers stay guarded through drop instead of shrinking into boxed strings.
    Ok((
        code,
        SecretText::new(SecretString::from(next_uri.as_str())),
        seed,
    ))
}

pub(crate) fn load(uri: &SecretText) -> Result<Option<Loaded>> {
    let raw = uri.expose();
    let Some(rest) = raw.strip_prefix(PREFIX) else {
        return Ok(None);
    };
    if raw
        .bytes()
        .any(|c| c.is_ascii_control() || c.is_ascii_whitespace() || c == b'#')
    {
        return Err(Error::InvalidUri);
    }
    let (label, query) = rest.split_once('?').ok_or(Error::InvalidUri)?;
    if label.is_empty() {
        return Err(Error::InvalidUri);
    }
    let parameters = Parameters::parse(query, PREFIX.len() + label.len() + 1)?;
    let mut adapted = Zeroizing::new(String::with_capacity(raw.len().saturating_add(16)));
    write!(&mut *adapted, "otpauth://totp/{label}?period=1").map_err(|_| Error::InvalidUri)?;
    for pair in query
        .split('&')
        .filter(|pair| !pair.starts_with("counter="))
    {
        adapted.push('&');
        adapted.push_str(pair);
    }
    // At a one-second step, the library's time/step moving factor is exactly the HOTP
    // counter. Its URI parser has the same nonzeroizing intermediates as the TOTP path.
    let generator = Totp::from_url_unchecked(adapted.as_str()).map_err(|_| Error::InvalidUri)?;
    // The library treats an issuer named Steam as an algorithm override.
    if generator.algorithm() != Algorithm::SHA1
        || generator.digits() != parameters.digits
        || generator.step() != 1
    {
        return Err(Error::InvalidUri);
    }
    Ok(Some(Loaded {
        generator,
        counter: parameters.counter,
        counter_range: parameters.counter_range,
    }))
}

struct Parameters {
    counter: u64,
    counter_range: Range<usize>,
    digits: u8,
}

impl Parameters {
    fn parse(query: &str, mut offset: usize) -> Result<Self> {
        let mut seen = 0u8;
        let mut counter = None;
        let mut counter_range = 0..0;
        let mut digits = 6;
        for pair in query.split('&') {
            let (key, value) = pair.split_once('=').ok_or(Error::InvalidUri)?;
            let bit = match key {
                "secret" if !value.is_empty() => 1,
                "counter" => {
                    counter = Some(decimal(value)?);
                    let start = offset + key.len() + 1;
                    counter_range = start..start + value.len();
                    2
                }
                "algorithm" if value == "SHA1" => 4,
                "digits" => {
                    digits = match value {
                        "6" => 6,
                        "7" => 7,
                        "8" => 8,
                        _ => return Err(Error::InvalidUri),
                    };
                    8
                }
                "issuer" if !value.is_empty() => 16,
                _ => return Err(Error::InvalidUri),
            };
            if seen & bit != 0 {
                return Err(Error::InvalidUri);
            }
            seen |= bit;
            offset += pair.len() + 1;
        }
        if seen & 1 == 0 {
            return Err(Error::InvalidUri);
        }
        Ok(Self {
            counter: counter.ok_or(Error::InvalidUri)?,
            counter_range,
            digits,
        })
    }
}

fn decimal(value: &str) -> Result<u64> {
    if value.is_empty() || !value.bytes().all(|c| c.is_ascii_digit()) {
        return Err(Error::InvalidUri);
    }
    value.parse().map_err(|_| Error::InvalidUri)
}

#[cfg(test)]
mod tests;
