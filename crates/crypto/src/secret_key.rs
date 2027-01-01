//! Secret Key: 128-bit second factor printed on the Emergency Kit.

use base32ct::{Base32UpperUnpadded, Encoding};
use secrecy::{ExposeSecret, SecretBox, SecretString};
use zeroize::Zeroizing;

use crate::{Error, Result, rng};

pub(crate) const LEN: usize = 16;
const PREFIX: &str = "RP1";
const GROUPS: [usize; 5] = [5, 5, 5, 5, 6];

#[derive(Debug)]
pub struct SecretKey(SecretBox<[u8; LEN]>);

impl SecretKey {
    /// # Errors
    /// [`Error::Rng`] if the OS generator fails.
    pub fn generate() -> Result<Self> {
        let mut bytes = Box::new([0u8; LEN]);
        rng::fill(bytes.as_mut())?;
        Ok(Self(SecretBox::new(bytes)))
    }

    /// Emergency Kit form: `RP1-XXXXX-XXXXX-XXXXX-XXXXX-XXXXXX`.
    #[must_use]
    pub fn to_text(&self) -> SecretString {
        let encoded = Zeroizing::new(Base32UpperUnpadded::encode_string(self.0.expose_secret()));
        let mut out = String::with_capacity(PREFIX.len() + encoded.len() + GROUPS.len());
        out.push_str(PREFIX);
        let mut rest = encoded.as_str();
        for len in GROUPS {
            let (group, tail) = rest.split_at(len.min(rest.len()));
            out.push('-');
            out.push_str(group);
            rest = tail;
        }
        SecretString::from(out)
    }

    /// Parse [`Self::to_text`] output; case-insensitive, ignores `-` and whitespace.
    ///
    /// # Errors
    /// [`Error::SecretKeyFormat`] on wrong prefix, alphabet or length.
    pub fn parse(text: &str) -> Result<Self> {
        // Sized up front (filtering only shrinks): growing would free unzeroized copies.
        let mut compact = Zeroizing::new(String::with_capacity(text.len()));
        compact.extend(
            text.chars()
                .filter(|c| *c != '-' && !c.is_whitespace())
                .map(|c| c.to_ascii_uppercase()),
        );
        let body = compact.strip_prefix(PREFIX).ok_or(Error::SecretKeyFormat)?;
        let mut bytes = Box::new([0u8; LEN]);
        let decoded = Base32UpperUnpadded::decode(body, bytes.as_mut())
            .map_err(|_| Error::SecretKeyFormat)?;
        if decoded.len() != LEN {
            return Err(Error::SecretKeyFormat);
        }
        Ok(Self(SecretBox::new(bytes)))
    }

    pub(crate) fn expose(&self) -> &[u8; LEN] {
        self.0.expose_secret()
    }

    pub(crate) fn from_raw(bytes: &[u8]) -> Result<Self> {
        let mut out = Box::new([0; LEN]);
        if bytes.len() != LEN {
            return Err(Error::Format);
        }
        out.copy_from_slice(bytes);
        Ok(Self(SecretBox::new(out)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_round_trips() -> Result<()> {
        let key = SecretKey::generate()?;
        let text = key.to_text();
        assert_eq!(
            SecretKey::parse(text.expose_secret())?.expose(),
            key.expose()
        );
        Ok(())
    }

    #[test]
    fn parse_accepts_lowercase_and_spaces() -> Result<()> {
        let key = SecretKey::generate()?;
        let sloppy = key
            .to_text()
            .expose_secret()
            .to_lowercase()
            .replace('-', " ");
        assert_eq!(SecretKey::parse(&sloppy)?.expose(), key.expose());
        Ok(())
    }

    #[test]
    fn text_has_kit_layout() -> Result<()> {
        let text = SecretKey::generate()?.to_text();
        let lens: Vec<usize> = text.expose_secret().split('-').map(str::len).collect();
        assert_eq!(lens, [3, 5, 5, 5, 5, 6]);
        Ok(())
    }

    #[test]
    fn parse_rejects_wrong_prefix_and_length() {
        assert!(SecretKey::parse("XX1-AAAAA-AAAAA-AAAAA-AAAAA-AAAAAA").is_err());
        assert!(SecretKey::parse("RP1-AAAAA").is_err());
    }
}
