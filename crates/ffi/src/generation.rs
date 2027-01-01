use rs_pass_generator::{PassphraseRules, PasswordRules, SitePasswordRules, passphrase, password};
use secrecy::ExposeSecret as _;

use crate::{FfiError, Result};

/// Password choices shown by the operating system's `AutoFill` UI.
#[derive(Debug, Clone, Copy, uniffi::Enum)]
pub enum PasswordSuggestionKind {
    Strong,
    Alphanumeric,
    Passphrase,
}

/// Generates a fresh credential for an `AutoFill` request without site-specific password rules.
///
/// # Errors
/// [`FfiError::Invalid`] if the generator fails.
#[uniffi::export]
pub fn generate_password_suggestion(kind: PasswordSuggestionKind) -> Result<String> {
    let secret = match kind {
        PasswordSuggestionKind::Strong => password(&PasswordRules::default()),
        PasswordSuggestionKind::Alphanumeric => password(&PasswordRules {
            symbols: false,
            ..PasswordRules::default()
        }),
        PasswordSuggestionKind::Passphrase => passphrase(&PassphraseRules::default()),
    };
    secret
        .map(|value| value.expose_secret().to_owned())
        .map_err(|_| FfiError::Invalid {
            reason: "password suggestion unavailable".into(),
        })
}

/// A suggestion whose value meets all supplied site and confirmation rules.
#[derive(uniffi::Record)]
pub struct SitePasswordSuggestion {
    pub kind: PasswordSuggestionKind,
    pub value: String,
}

impl core::fmt::Debug for SitePasswordSuggestion {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SitePasswordSuggestion")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// Compatible suggestions in system display order. The OS falls back if no kind fits.
///
/// # Errors
/// [`FfiError::Invalid`] for incompatible or unreadable rules, or unavailable randomness.
#[uniffi::export]
#[expect(clippy::needless_pass_by_value, reason = "UniFFI sequence of strings")]
pub fn generate_site_password_suggestions(
    descriptors: Vec<String>,
) -> Result<Vec<SitePasswordSuggestion>> {
    let unavailable = |_| FfiError::Invalid {
        reason: "password suggestion unavailable".into(),
    };
    let rules = SitePasswordRules::parse(&descriptors).map_err(unavailable)?;
    let mut out = Vec::new();
    for (kind, alphanumeric) in [
        (PasswordSuggestionKind::Strong, false),
        (PasswordSuggestionKind::Alphanumeric, true),
    ] {
        if let Some(secret) = rules.generate(alphanumeric).map_err(unavailable)? {
            out.push(SitePasswordSuggestion {
                kind,
                value: secret.expose_secret().to_owned(),
            });
        }
    }
    let phrase = passphrase(&PassphraseRules::default()).map_err(unavailable)?;
    if rules.accepts(phrase.expose_secret()) {
        out.push(SitePasswordSuggestion {
            kind: PasswordSuggestionKind::Passphrase,
            value: phrase.expose_secret().to_owned(),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn site_passwords_honor_both_fields_and_platform_quirks() -> Result<()> {
        let choices = generate_site_password_suggestions(vec![
            "minlength: 12; required: upper; required: digit; allowed: lower, [@];".into(),
            "maxlength: 12; allowed: upper, digit, [@];".into(),
            "required: [@]; allowed: upper, digit; max-consecutive: 1;".into(),
        ])?;
        let [suggestion] = choices.as_slice() else {
            panic!("expected one compatible kind")
        };
        assert!(matches!(suggestion.kind, PasswordSuggestionKind::Strong));
        let bytes = suggestion.value.as_bytes();
        assert_eq!(bytes.len(), 12);
        assert!(bytes.iter().any(u8::is_ascii_uppercase) && bytes.iter().any(u8::is_ascii_digit));
        assert!(
            bytes.contains(&b'@')
                && bytes
                    .iter()
                    .all(|c| *c == b'@' || c.is_ascii_uppercase() || c.is_ascii_digit())
        );
        assert!(bytes.windows(2).all(|w| w.first() != w.last()));
        assert!(!format!("{suggestion:?}").contains(&suggestion.value));
        Ok(())
    }

    #[test]
    fn restrictive_sites_only_get_compatible_kinds() -> Result<()> {
        let choices = generate_site_password_suggestions(vec![
            "allowed: digit; minlength: 23; maxlength: 23; max-consecutive: 1".into(),
        ])?;
        let [suggestion] = choices.as_slice() else {
            panic!("expected only an alphanumeric password")
        };
        assert!(matches!(
            suggestion.kind,
            PasswordSuggestionKind::Alphanumeric
        ));
        assert_eq!(suggestion.value.len(), 23);
        assert!(suggestion.value.bytes().all(|c| c.is_ascii_digit()));
        assert!(
            suggestion
                .value
                .as_bytes()
                .windows(2)
                .all(|w| w.first() != w.last())
        );
        assert!(
            generate_site_password_suggestions(vec![
                "maxlength: 1; required: upper; required: digit".into()
            ])?
            .is_empty()
        );

        for predictable in [
            "allowed: [a]",
            "allowed: [ab]; max-consecutive: 1",
            "allowed: digit; maxlength: 4",
        ] {
            assert!(generate_site_password_suggestions(vec![predictable.into()])?.is_empty());
        }
        for descriptors in [
            vec!["allowed: upper".into(), "required: digit".into()],
            vec!["minlength: 1025".into()],
            vec!["unsupported: confidential".into()],
            vec!["ü".into()],
            vec![" ".repeat(4097)],
        ] {
            assert!(
                matches!(generate_site_password_suggestions(descriptors), Err(FfiError::Invalid { reason }) if reason == "password suggestion unavailable")
            );
        }
        Ok(())
    }

    #[test]
    fn suggestions_match_the_os_password_kinds() -> Result<()> {
        let strong = generate_password_suggestion(PasswordSuggestionKind::Strong)?;
        assert!(strong.len() == 20 && strong.bytes().any(|byte| byte.is_ascii_punctuation()));

        let alphanumeric = generate_password_suggestion(PasswordSuggestionKind::Alphanumeric)?;
        assert!(
            alphanumeric.len() == 20
                && alphanumeric
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric())
        );

        let words = generate_password_suggestion(PasswordSuggestionKind::Passphrase)?;
        assert_eq!(words.split('-').count(), 6);
        Ok(())
    }
}
