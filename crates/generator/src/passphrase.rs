use secrecy::SecretString;
use zeroize::Zeroizing;

use crate::{Error, Result, rng};

/// EFF large wordlist (7776 words, CC-BY-3.0-US; `THIRD_PARTY_NOTICES.md`).
const WORDLIST: &str = include_str!("../data/eff_large_wordlist.txt");

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassphraseRules {
    pub words: usize,
    pub separator: String,
    pub capitalize: bool,
}

impl Default for PassphraseRules {
    fn default() -> Self {
        Self {
            words: 6,
            separator: "-".to_owned(),
            capitalize: false,
        }
    }
}

impl PassphraseRules {
    /// log2 of the number of passphrases [`passphrase`] can produce; capitalisation and separator add none.
    #[must_use]
    #[expect(
        clippy::cast_precision_loss,
        reason = "word and charset counts are tiny"
    )]
    pub fn entropy_bits(&self) -> f64 {
        self.words as f64 * (WORDLIST.lines().count() as f64).log2()
    }
}

/// `words` independent uniform picks from the EFF list (~12.9 bits each).
///
/// # Errors
/// [`Error::Rules`] if `words` is outside 3..=20; [`Error::Rng`] if the OS generator fails.
pub fn passphrase(rules: &PassphraseRules) -> Result<SecretString> {
    crate::operation_log::run("passphrase", || {
        if !(3..=20).contains(&rules.words) {
            return Err(Error::Rules("word count out of range"));
        }
        let list: Vec<&str> = WORDLIST.lines().collect();
        let mut out = Zeroizing::new(String::with_capacity(rules.words * 12));
        for i in 0..rules.words {
            if i > 0 {
                out.push_str(&rules.separator);
            }
            let word = list
                .get(rng::index(list.len())?)
                .copied()
                .unwrap_or_default();
            let mut chars = word.chars();
            if let (true, Some(first)) = (rules.capitalize, chars.next()) {
                out.extend(first.to_uppercase());
                out.push_str(chars.as_str());
            } else {
                out.push_str(word);
            }
        }
        Ok(SecretString::from(out.as_str()))
    })
}

#[cfg(test)]
mod tests {
    use secrecy::ExposeSecret;

    use super::*;

    #[test]
    fn entropy_is_words_times_bits_of_the_complete_eff_large_list() {
        let words: std::collections::BTreeSet<&str> = WORDLIST.lines().collect();
        assert_eq!(words.len(), 7776);
        let rules = PassphraseRules {
            words: 5,
            ..PassphraseRules::default()
        };
        assert!((rules.entropy_bits() - 5.0 * 7776f64.log2()).abs() < 1e-9);
    }

    #[test]
    fn uses_requested_word_count_and_separator() -> Result<()> {
        let rules = PassphraseRules {
            words: 5,
            separator: ".".into(),
            capitalize: true,
        };
        let phrase = passphrase(&rules)?;
        let parts: Vec<&str> = phrase.expose_secret().split('.').collect();
        assert_eq!(parts.len(), 5);
        assert!(
            parts
                .iter()
                .all(|w| w.starts_with(|c: char| c.is_ascii_uppercase()))
        );
        Ok(())
    }
}
