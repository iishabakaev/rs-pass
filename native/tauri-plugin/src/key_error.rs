//! Native key errors carry fixed categories and optional numeric OS status; never descriptions.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyErrorKind {
    Cancelled,
    Invalidated,
    NotRecognized,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySource {
    Keychain,
    Keystore,
    Biometric,
}

impl KeySource {
    #[must_use]
    pub const fn token(self) -> &'static str {
        match self {
            Self::Keychain => "KC",
            Self::Keystore => "KS",
            Self::Biometric => "BIO",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyError {
    pub kind: KeyErrorKind,
    pub source: KeySource,
    pub status: Option<i32>,
}

impl KeyError {
    #[must_use]
    pub fn parse(code: &str) -> Option<Self> {
        let mut parts = code.split(':');
        let source = match parts.next()? {
            "KC" => KeySource::Keychain,
            "KS" => KeySource::Keystore,
            "BIO" => KeySource::Biometric,
            _ => return None,
        };
        let kind = match parts.next()? {
            "CANCELLED" => KeyErrorKind::Cancelled,
            "INVALIDATED" => KeyErrorKind::Invalidated,
            "NOTRECOGNIZED" => KeyErrorKind::NotRecognized,
            "FAILED" => KeyErrorKind::Failed,
            _ => return None,
        };
        let status = parts.next().map(str::parse::<i32>).transpose().ok()?;
        parts.next().is_none().then_some(Self {
            kind,
            source,
            status,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_status_payload_retains_policy_kind_without_arbitrary_data() {
        let error = KeyError::parse("KC:FAILED:-25308").expect("key error");
        assert_eq!(error.kind, KeyErrorKind::Failed);
        assert_eq!(error.source.token(), "KC");
        assert_eq!(error.status, Some(-25308));
        let locked = KeyError::parse("BIO:NOTRECOGNIZED:7").expect("lockout");
        assert_eq!(locked.kind, KeyErrorKind::NotRecognized);
        assert_eq!(locked.status, Some(7));
        for input in [
            "KC:FAILED:secret",
            "KC:FAILED:2147483648",
            "KC:FAILED:1:secret",
            "URL:FAILED:1",
            "KC:secret",
        ] {
            assert!(KeyError::parse(input).is_none(), "{input}");
        }
    }
}
