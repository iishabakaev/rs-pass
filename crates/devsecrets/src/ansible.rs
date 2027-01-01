//! ansible-vault import (`docs/product/dev-secrets.md` § Import): whole-file and YAML
//! inline `!vault` values using `$ANSIBLE_VAULT;1.1;AES256` / `1.2;AES256;<label>`.
//! Read-only; rs-pass never writes the foreign format.
//!
//! Body: hex lines → `hex(salt) \n hex(hmac) \n hex(ciphertext)`; PBKDF2-HMAC-SHA256
//! (10 000 rounds, 80 bytes) → AES-256 key | HMAC key | CTR IV; HMAC-SHA256 over the
//! ciphertext checked before AES-256-CTR decryption; PKCS#7 padding.

use aes::Aes256;
use ctr::Ctr128BE;
use ctr::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, KeyInit, Mac};
use secrecy::{ExposeSecret, SecretString};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{Error, Format, Result};

mod inline;

const MAGIC: &str = "$ANSIBLE_VAULT";
const ROUNDS: u32 = 10_000;
const KEY_LEN: usize = 32;
const IV_LEN: usize = 16;
const BLOCK: usize = 16;

fn malformed(reason: &str) -> Error {
    Error::Parse {
        format: Format::Binary,
        reason: format!("ansible-vault: {reason}"),
    }
}

fn hex_decode(text: &str) -> Result<Vec<u8>> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .map(|b| match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => Err(malformed("invalid hex")),
        })
        .collect::<Result<_>>()?;
    if !digits.len().is_multiple_of(2) {
        return Err(malformed("odd hex length"));
    }
    Ok(digits
        .as_chunks::<2>()
        .0
        .iter()
        .map(|[hi, lo]| (hi << 4) | lo)
        .collect())
}

/// Header line checked; returns the hex body.
fn body(file: &[u8]) -> Result<&str> {
    let text = core::str::from_utf8(file).map_err(|_| malformed("not UTF-8"))?;
    let (header, rest) = text
        .trim_start()
        .split_once('\n')
        .ok_or_else(|| malformed("no body"))?;
    let fields: Vec<&str> = header.trim_end().split(';').collect();
    match fields.as_slice() {
        [MAGIC, "1.1", "AES256"] | [MAGIC, "1.2", "AES256", _] => Ok(rest),
        [MAGIC, ..] => Err(malformed("unsupported version or cipher")),
        _ => Err(malformed("missing $ANSIBLE_VAULT header")),
    }
}

/// `(salt, hmac, ciphertext)` from the hex body.
fn parts(body: &str) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let inner = hex_decode(body)?;
    let inner = core::str::from_utf8(&inner).map_err(|_| malformed("inner text not UTF-8"))?;
    let mut lines = inner.split('\n');
    let (Some(salt), Some(tag), Some(ct)) = (lines.next(), lines.next(), lines.next()) else {
        return Err(malformed("expected salt, hmac and ciphertext"));
    };
    let (salt, tag, ct) = (hex_decode(salt)?, hex_decode(tag)?, hex_decode(ct)?);
    if salt.is_empty() || tag.len() != 32 || ct.is_empty() || ct.len() % BLOCK != 0 {
        return Err(malformed("bad field length"));
    }
    Ok((salt, tag, ct))
}

fn unpad(mut plain: Zeroizing<Vec<u8>>) -> Result<Zeroizing<Vec<u8>>> {
    let pad = usize::from(*plain.last().ok_or(Error::Integrity)?);
    let ok = (1..=BLOCK).contains(&pad)
        && pad <= plain.len()
        && plain
            .get(plain.len() - pad..)
            .is_some_and(|tail| tail.iter().all(|b| usize::from(*b) == pad));
    if !ok {
        return Err(Error::Integrity);
    }
    let keep = plain.len() - pad;
    plain.truncate(keep);
    Ok(plain)
}

/// Decrypt a whole ansible-vault file with its vault password.
///
/// # Errors
/// [`Error::Parse`] for a malformed file; [`Error::Integrity`] for a wrong password or a
/// modified file (HMAC mismatch, bad padding).
pub fn ansible_vault_decrypt(file: &[u8], password: &SecretString) -> Result<Zeroizing<Vec<u8>>> {
    crate::operation_log::run("ansible_decrypt", Format::Binary, || {
        let (salt, tag, ciphertext) = parts(body(file)?)?;
        let mut derived = Zeroizing::new([0u8; 2 * KEY_LEN + IV_LEN]);
        pbkdf2::pbkdf2_hmac::<Sha256>(
            password.expose_secret().as_bytes(),
            &salt,
            ROUNDS,
            derived.as_mut(),
        );
        let (aes_key, rest) = derived.split_at(KEY_LEN);
        let (hmac_key, iv) = rest.split_at(KEY_LEN);
        let mut mac = Hmac::<Sha256>::new_from_slice(hmac_key).map_err(|_| Error::Integrity)?;
        mac.update(&ciphertext);
        let expected = mac.finalize().into_bytes();
        if !bool::from(expected.as_slice().ct_eq(&tag)) {
            return Err(Error::Integrity);
        }
        let mut plain = Zeroizing::new(ciphertext);
        Ctr128BE::<Aes256>::new_from_slices(aes_key, iv)
            .map_err(|_| Error::Integrity)?
            .apply_keystream(&mut plain);
        unpad(plain)
    })
}

/// Decrypt a whole ansible-vault file or the `!vault` string values in a YAML mapping.
///
/// Whole-file plaintext is returned unchanged for the caller to parse as `format`.
/// Inline input requires [`Format::Yaml`]; decrypted values remain strings, and untagged
/// scalars are not decrypted. YAML comments and scalar styles are normalized away.
///
/// # Errors
/// [`Error::Parse`] for malformed input, unsupported YAML features, non-UTF-8 inline
/// plaintext, input without any `!vault` value, or another inline output format;
/// [`Error::Integrity`] for a wrong password or modified ciphertext.
pub fn ansible_vault_import(
    file: &[u8],
    password: &SecretString,
    format: Format,
) -> Result<Zeroizing<Vec<u8>>> {
    crate::operation_log::run("ansible_import", format, || {
        if core::str::from_utf8(file).is_ok_and(|text| text.trim_start().starts_with(MAGIC)) {
            return ansible_vault_decrypt(file, password);
        }
        if format != Format::Yaml {
            return Err(Error::Parse {
                format,
                reason: "inline ansible-vault input requires YAML".to_owned(),
            });
        }
        inline::decrypt(file, password)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_decodes_and_rejects_bad_input() -> Result<()> {
        assert_eq!(hex_decode("0aFf\n10")?, [0x0a, 0xff, 0x10]);
        assert!(hex_decode("abc").is_err());
        assert!(hex_decode("zz").is_err());
        Ok(())
    }

    #[test]
    fn padding_is_validated() {
        let ok = Zeroizing::new(vec![1, 2, 3, 3, 3, 3]);
        assert_eq!(unpad(ok).ok().map(|p| p.to_vec()), Some(vec![1, 2, 3]));
        assert!(unpad(Zeroizing::new(vec![1, 2, 0])).is_err());
        assert!(unpad(Zeroizing::new(vec![1, 2, 2, 3])).is_err());
        assert!(unpad(Zeroizing::new(Vec::new())).is_err());
    }
}
