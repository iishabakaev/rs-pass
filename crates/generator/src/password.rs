use secrecy::SecretString;
use zeroize::Zeroizing;

use crate::{Error, Result, rng};

const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
const SYMBOLS: &str = "!@#$%^&*()-_=+[]{};:,.?/";
const AMBIGUOUS: &str = "Il1O0";

#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(clippy::struct_excessive_bools, reason = "independent user toggles")]
pub struct PasswordRules {
    pub length: usize,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub avoid_ambiguous: bool,
}

impl Default for PasswordRules {
    fn default() -> Self {
        Self {
            length: 20,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            avoid_ambiguous: false,
        }
    }
}

impl PasswordRules {
    fn classes(&self) -> Vec<Vec<char>> {
        [
            (self.lowercase, LOWER),
            (self.uppercase, UPPER),
            (self.digits, DIGITS),
            (self.symbols, SYMBOLS),
        ]
        .into_iter()
        .filter(|(on, _)| *on)
        .map(|(_, set)| {
            set.chars()
                .filter(|c| !self.avoid_ambiguous || !AMBIGUOUS.contains(*c))
                .collect()
        })
        .collect()
    }

    /// log2 of the number of passwords [`password`] can produce: strings of `length` over the
    /// enabled alphabet holding every enabled class (inclusion-exclusion). 0 for invalid rules.
    #[must_use]
    #[expect(
        clippy::cast_precision_loss,
        reason = "word and charset counts are tiny"
    )]
    pub fn entropy_bits(&self) -> f64 {
        let sizes: Vec<f64> = self.classes().iter().map(|c| c.len() as f64).collect();
        let total: f64 = sizes.iter().sum();
        let Ok(length) = i32::try_from(self.length) else {
            return 0.0;
        };
        if total == 0.0 {
            return 0.0;
        }
        // Share of all `total^length` strings that hit every class.
        let share: f64 = (0..1usize << sizes.len())
            .map(|mask| {
                let missing: f64 = (0..sizes.len())
                    .filter(|i| mask & (1 << i) != 0)
                    .filter_map(|i| sizes.get(i))
                    .sum();
                let sign = if mask.count_ones() % 2 == 0 {
                    1.0
                } else {
                    -1.0
                };
                sign * (1.0 - missing / total).powi(length)
            })
            .sum();
        (f64::from(length) * total.log2() + share.log2()).max(0.0)
    }
}

/// Uniform over all strings of `length` from enabled classes that contain each enabled class.
///
/// # Errors
/// [`Error::Rules`] if no class is enabled or `length` is below the class count or above 1024;
/// [`Error::Rng`] if the OS generator fails.
pub fn password(rules: &PasswordRules) -> Result<SecretString> {
    crate::operation_log::run("password", || {
        let classes = rules.classes();
        if classes.is_empty() {
            return Err(Error::Rules("no character class enabled"));
        }
        if rules.length < classes.len() || rules.length > 1024 {
            return Err(Error::Rules("length out of range"));
        }
        let alphabet: Vec<char> = classes.concat();
        loop {
            let mut out = Zeroizing::new(String::with_capacity(rules.length));
            for _ in 0..rules.length {
                out.push(
                    alphabet
                        .get(rng::index(alphabet.len())?)
                        .copied()
                        .unwrap_or('?'),
                );
            }
            if classes
                .iter()
                .all(|set| out.chars().any(|c| set.contains(&c)))
            {
                return Ok(SecretString::from(out.as_str()));
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use secrecy::ExposeSecret;

    use super::*;

    proptest! {
        #[test]
        fn honours_length_and_classes(length in 4usize..64, symbols: bool, avoid_ambiguous: bool) {
            let rules = PasswordRules { length, symbols, avoid_ambiguous, ..PasswordRules::default() };
            let pw = password(&rules)?;
            let pw = pw.expose_secret();
            prop_assert_eq!(pw.chars().count(), length);
            prop_assert!(pw.chars().any(|c| c.is_ascii_digit()));
            prop_assert_eq!(pw.chars().any(|c| SYMBOLS.contains(c)), symbols);
            if avoid_ambiguous {
                prop_assert!(!pw.chars().any(|c| AMBIGUOUS.contains(c)));
            }
        }
    }

    #[test]
    fn entropy_counts_class_complete_strings() {
        let digits_only = PasswordRules {
            length: 4,
            lowercase: false,
            uppercase: false,
            symbols: false,
            ..PasswordRules::default()
        };
        assert!((digits_only.entropy_bits() - 10_000f64.log2()).abs() < 1e-9);
        // 2-char strings over a+d classes with one of each: 2 * 26 * 10.
        let two = PasswordRules {
            length: 2,
            uppercase: false,
            symbols: false,
            ..PasswordRules::default()
        };
        assert!((two.entropy_bits() - 520f64.log2()).abs() < 1e-9);
    }

    #[test]
    fn long_passwords_exceed_zxcvbn_cap() {
        let bits = |length| {
            PasswordRules {
                length,
                ..PasswordRules::default()
            }
            .entropy_bits()
        };
        assert!((128.0..130.0).contains(&bits(20)));
        assert!(bits(128) > 820.0);
    }

    #[test]
    fn rejects_impossible_rules() {
        let none = PasswordRules {
            lowercase: false,
            uppercase: false,
            digits: false,
            symbols: false,
            ..PasswordRules::default()
        };
        assert!(password(&none).is_err());
        assert!(
            password(&PasswordRules {
                length: 3,
                ..PasswordRules::default()
            })
            .is_err()
        );
    }
}
