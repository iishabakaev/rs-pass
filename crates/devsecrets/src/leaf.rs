//! Leaf values: typed scalars, `ENC[rsp1,…]` tokens, `rs-pass://` references.

use base64ct::{Base64UrlUnpadded, Encoding};
use zeroize::Zeroizing;

pub(crate) const TOKEN_PREFIX: &str = "ENC[rsp1,";
pub(crate) const REFERENCE_PREFIX: &str = "rs-pass://";

/// Plaintext scalar with its type (kept inside the ciphertext). `Debug` shows the type only.
#[derive(Clone, PartialEq)]
pub(crate) enum Scalar {
    Str(String),
    /// Integer as written.
    Int(String),
    /// Float as written.
    Float(String),
    Bool(bool),
    Null,
    /// Whole-file content.
    Bytes(Vec<u8>),
}

impl core::fmt::Debug for Scalar {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Str(_) => "Str(..)",
            Self::Int(_) => "Int(..)",
            Self::Float(_) => "Float(..)",
            Self::Bool(_) => "Bool(..)",
            Self::Null => "Null",
            Self::Bytes(_) => "Bytes(..)",
        })
    }
}

impl Scalar {
    pub(crate) fn tag_and_bytes(&self) -> (u8, Zeroizing<Vec<u8>>) {
        let (tag, bytes): (u8, &[u8]) = match self {
            Self::Str(s) => (1, s.as_bytes()),
            Self::Int(s) => (2, s.as_bytes()),
            Self::Float(s) => (3, s.as_bytes()),
            Self::Bool(true) => (4, b"true"),
            Self::Bool(false) => (4, b"false"),
            Self::Null => (5, b""),
            Self::Bytes(b) => (6, b),
        };
        (tag, Zeroizing::new(bytes.to_vec()))
    }

    pub(crate) fn from_tagged(bytes: &[u8]) -> Option<Self> {
        let (tag, rest) = bytes.split_first()?;
        let text = || core::str::from_utf8(rest).ok().map(str::to_owned);
        Some(match tag {
            1 => Self::Str(text()?),
            2 => Self::Int(text()?),
            3 => Self::Float(text()?),
            4 => Self::Bool(rest == b"true"),
            5 => Self::Null,
            6 => Self::Bytes(rest.to_vec()),
            _ => return None,
        })
    }

    /// String form for env vars.
    pub(crate) fn text(&self) -> Option<String> {
        match self {
            Self::Str(s) | Self::Int(s) | Self::Float(s) => Some(s.clone()),
            Self::Bool(b) => Some(b.to_string()),
            Self::Null => Some(String::new()),
            Self::Bytes(_) => None,
        }
    }
}

/// A leaf as found in a file.
pub(crate) enum Leaf {
    Plain(Scalar),
    /// `ENC[rsp1,…]` ciphertext token (whole string).
    Encrypted(String),
    Reference(String),
}

pub(crate) fn classify(scalar: Scalar) -> Leaf {
    match scalar {
        Scalar::Str(s) if s.starts_with(TOKEN_PREFIX) && s.ends_with(']') => Leaf::Encrypted(s),
        Scalar::Str(s) if s.starts_with(REFERENCE_PREFIX) => Leaf::Reference(s),
        other => Leaf::Plain(other),
    }
}

pub(crate) fn token(sealed: &[u8]) -> String {
    format!(
        "{TOKEN_PREFIX}{}]",
        Base64UrlUnpadded::encode_string(sealed)
    )
}

pub(crate) fn untoken(token: &str) -> Option<Vec<u8>> {
    let body = token.strip_prefix(TOKEN_PREFIX)?.strip_suffix(']')?;
    Base64UrlUnpadded::decode_vec(body).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scalar_debug_omits_value() {
        for scalar in [
            Scalar::Str("s3cret-value".into()),
            Scalar::Int("424242".into()),
            Scalar::Bytes(b"s3cret-bytes".to_vec()),
        ] {
            let debug = format!("{scalar:?}");
            assert!(
                !debug.contains("s3cret") && !debug.contains("424242"),
                "{debug}"
            );
            assert!(!debug.contains("115, 51"), "{debug}");
        }
    }
}
