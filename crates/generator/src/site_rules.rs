//! The password field, confirmation field and site quirks each constrain the same candidate.
use password_rules_parser::{CharacterClass, parse_password_rules};
use secrecy::SecretString;
use zeroize::Zeroizing;

use crate::{Error, Result, rng};

const INVALID: Error = Error::Rules("invalid site password rules");
const MAX_LENGTH: usize = 1024;

/// Intersection of the site's password descriptors, limited to printable ASCII.
pub struct SitePasswordRules {
    allowed: Vec<u8>,
    required: Vec<Vec<u8>>,
    min: usize,
    max: usize,
    max_run: usize,
}

impl core::fmt::Debug for SitePasswordRules {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SitePasswordRules").finish_non_exhaustive()
    }
}

fn alphabet<'a>(classes: impl Iterator<Item = &'a CharacterClass>) -> Vec<u8> {
    let mut bytes: Vec<_> = classes
        .flat_map(CharacterClass::chars)
        .filter_map(|c| u8::try_from(c).ok())
        .collect();
    bytes.sort_unstable();
    bytes.dedup();
    bytes
}

impl SitePasswordRules {
    /// Parse the rules supplied by the OS. Each repeated `required` directive needs a
    /// matching character. Alternatives within one directive form a union.
    ///
    /// # Errors
    /// [`Error::Rules`] for malformed, incompatible or oversized descriptors.
    pub fn parse(descriptors: &[String]) -> Result<Self> {
        let mut rules = Self {
            allowed: (b' '..=b'~').collect(),
            required: Vec::new(),
            min: 1,
            max: MAX_LENGTH,
            max_run: MAX_LENGTH,
        };
        if descriptors.len() > 3 {
            return Err(INVALID);
        }
        for raw in descriptors {
            if raw.len() > 4096 || !raw.is_ascii() {
                return Err(INVALID);
            }
            if raw.trim().is_empty() {
                continue;
            }
            let parsed = parse_password_rules(raw, true).map_err(|_| INVALID)?;
            let allowed = alphabet(
                parsed
                    .allowed
                    .iter()
                    .chain(parsed.required.iter().flatten()),
            );
            rules.allowed.retain(|ch| allowed.contains(ch));
            rules
                .required
                .extend(parsed.required.iter().map(|group| alphabet(group.iter())));
            if let Some(n) = parsed.min_length {
                rules.min = rules.min.max(n as usize);
            }
            if let Some(n) = parsed.max_length {
                rules.max = rules.max.min(n as usize);
            }
            if let Some(n) = parsed.max_consecutive {
                rules.max_run = rules.max_run.min(n as usize);
            }
        }
        if rules.min > rules.max || rules.max_run == 0 || rules.allowed.is_empty() {
            return Err(INVALID);
        }
        for group in &mut rules.required {
            group.retain(|ch| rules.allowed.contains(ch));
            if group.is_empty() {
                return Err(INVALID);
            }
        }
        rules.required.sort_unstable();
        rules.required.dedup();
        Ok(rules)
    }

    /// Checks a generated password or passphrase against all descriptors.
    #[must_use]
    pub fn accepts(&self, value: &str) -> bool {
        if !(self.min..=self.max).contains(&value.len()) {
            return false;
        }
        let mut last = None;
        let mut run = 0;
        for ch in value.bytes() {
            if !self.allowed.contains(&ch) {
                return false;
            }
            run = if last == Some(ch) { run + 1 } else { 1 };
            if run > self.max_run {
                return false;
            }
            last = Some(ch);
        }
        self.required
            .iter()
            .all(|group| value.bytes().any(|ch| group.contains(&ch)))
    }

    /// Generate a password, optionally limited to letters and digits. A required group
    /// gets a randomly positioned slot. Every returned candidate passes `accepts`.
    ///
    /// # Errors
    /// [`Error::Rng`] if OS randomness is unavailable.
    pub fn generate(&self, alphanumeric: bool) -> Result<Option<SecretString>> {
        let valid = |ch: &u8| !alphanumeric || ch.is_ascii_alphanumeric();
        let allowed: Vec<_> = self.allowed.iter().copied().filter(valid).collect();
        let mut required: Vec<Vec<u8>> = self
            .required
            .iter()
            .map(|group| group.iter().copied().filter(valid).collect())
            .collect();
        if !alphanumeric {
            // Apple's strong suggestion kind contains both alphanumerics and special characters.
            required.push(
                allowed
                    .iter()
                    .copied()
                    .filter(u8::is_ascii_alphanumeric)
                    .collect(),
            );
            required.push(
                allowed
                    .iter()
                    .copied()
                    .filter(|ch| !ch.is_ascii_alphanumeric())
                    .collect(),
            );
        }
        if allowed.is_empty() || required.iter().any(Vec::is_empty) {
            return Ok(None);
        }
        // A character from the smaller set also satisfies any containing set.
        required.sort_by_key(Vec::len);
        let mut needed: Vec<&[u8]> = Vec::new();
        for group in &required {
            if !needed
                .iter()
                .any(|subset| subset.iter().all(|c| group.contains(c)))
            {
                needed.push(group);
            }
        }
        let len = crate::PasswordRules::default()
            .length
            .max(needed.len())
            .clamp(self.min, self.max);
        if needed.len() > len {
            return Ok(None);
        }
        let mut slots = needed;
        slots.resize(len, &allowed);
        // A site can request a known password, e.g. a single allowed letter. Count the
        // random choices even with a fixed slot order and the previous byte unavailable.
        // Use the generator's strongest zxcvbn category (10^10 guesses) as the floor.
        let choices = |pool: &[u8]| -> u64 {
            u64::try_from(
                pool.len()
                    .saturating_sub(usize::from(self.max_run < self.max)),
            )
            .unwrap_or(0)
            .max(1)
        };
        let mut space = slots
            .iter()
            .fold(1u64, |n, pool| n.saturating_mul(choices(pool)));
        while space < 10_000_000_000 {
            if slots.len() == self.max || choices(&allowed) == 1 {
                return Ok(None);
            }
            slots.push(&allowed);
            space = space.saturating_mul(choices(&allowed));
        }
        for _ in 0..32 {
            for i in (1..slots.len()).rev() {
                slots.swap(i, rng::index(i + 1)?);
            }
            if let Some(secret) = self.candidate(&slots, &required)? {
                return Ok(Some(secret));
            }
        }
        Ok(None)
    }

    fn candidate(&self, slots: &[&[u8]], required: &[Vec<u8>]) -> Result<Option<SecretString>> {
        let mut out = Zeroizing::new(String::with_capacity(slots.len()));
        let mut last = None;
        let mut run = 0;
        for pool in slots {
            // All pools are sorted and unique. At the run limit, sample around the last byte.
            let skip = last
                .filter(|_| run >= self.max_run)
                .and_then(|c| pool.binary_search(&c).ok());
            let count = pool.len() - usize::from(skip.is_some());
            if count == 0 {
                return Ok(None);
            }
            let i = rng::index(count)?;
            let Some(&c) = pool.get(i + usize::from(skip.is_some_and(|s| i >= s))) else {
                return Err(INVALID);
            };
            out.push(char::from(c));
            run = if last == Some(c) { run + 1 } else { 1 };
            last = Some(c);
        }
        Ok(required
            .iter()
            .all(|group| out.bytes().any(|c| group.contains(&c)))
            .then(|| SecretString::from(out.as_str())))
    }
}
