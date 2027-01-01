use secrecy::{ExposeSecret, SecretString};

/// zxcvbn estimate. `score` 0..=4 (4 = more than 10^10 guesses).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Strength {
    pub score: u8,
    pub guesses_log10: f64,
    /// zxcvbn counts guesses in `u64` and saturates: the real count is at least `2^64`.
    pub capped: bool,
}

/// `user_inputs`: item title, username, URLs, penalised if reused in the password.
#[must_use]
pub fn strength(password: &SecretString, user_inputs: &[&str]) -> Strength {
    let entropy = zxcvbn::zxcvbn(password.expose_secret(), user_inputs);
    Strength {
        score: entropy.score().into(),
        guesses_log10: entropy.guesses_log10(),
        capped: entropy.guesses() == u64::MAX,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn common_password_scores_low_and_generated_high() -> crate::Result<()> {
        assert_eq!(strength(&SecretString::from("password1"), &[]).score, 0);
        let generated = crate::password(&crate::PasswordRules::default())?;
        assert_eq!(strength(&generated, &[]).score, 4);
        Ok(())
    }

    #[test]
    fn long_random_password_is_marked_capped() -> crate::Result<()> {
        let rules = crate::PasswordRules {
            length: 128,
            ..crate::PasswordRules::default()
        };
        let estimate = strength(&crate::password(&rules)?, &[]);
        assert!(estimate.capped);
        assert!(!strength(&SecretString::from("password1"), &[]).capped);
        Ok(())
    }
}
