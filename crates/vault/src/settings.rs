//! Per-vault app settings, plaintext in `meta` (`docs/product/features.md` § Security UX).

use crate::store::set_meta;
use crate::{Result, Vault};

/// `0` disables the timer, except `background_lock_seconds` (`0` = at once,
/// [`Settings::BACKGROUND_LOCK_NEVER`] = never).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    pub auto_lock_minutes: u32,
    pub clipboard_clear_seconds: u32,
    /// Phones: lock after this long in the background.
    pub background_lock_seconds: u32,
}

impl Settings {
    /// `background_lock_seconds`: no lock for time in the background (inactivity still locks).
    pub const BACKGROUND_LOCK_NEVER: u32 = u32::MAX;

    /// Time in the background before the phone app locks; `None` = never.
    #[must_use]
    pub fn background_lock(&self) -> Option<std::time::Duration> {
        (self.background_lock_seconds != Self::BACKGROUND_LOCK_NEVER)
            .then(|| std::time::Duration::from_secs(self.background_lock_seconds.into()))
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            auto_lock_minutes: 15,
            clipboard_clear_seconds: 30,
            background_lock_seconds: 120,
        }
    }
}

const AUTO_LOCK: &str = "settings.auto_lock_minutes";
const CLIPBOARD: &str = "settings.clipboard_clear_seconds";
const BACKGROUND_LOCK: &str = "settings.background_lock_seconds";

impl Vault {
    /// Stored settings; defaults for unset values.
    ///
    /// # Errors
    /// Storage errors.
    pub fn settings(&self) -> Result<Settings> {
        let default = Settings::default();
        Ok(Settings {
            auto_lock_minutes: self
                .store
                .meta(AUTO_LOCK)?
                .unwrap_or(default.auto_lock_minutes),
            clipboard_clear_seconds: self
                .store
                .meta(CLIPBOARD)?
                .unwrap_or(default.clipboard_clear_seconds),
            background_lock_seconds: self
                .store
                .meta(BACKGROUND_LOCK)?
                .unwrap_or(default.background_lock_seconds),
        })
    }

    /// # Errors
    /// Storage errors.
    pub fn set_settings(&mut self, settings: &Settings) -> Result<()> {
        let tx = self.store.transaction()?;
        set_meta(&tx, AUTO_LOCK, &settings.auto_lock_minutes)?;
        set_meta(&tx, CLIPBOARD, &settings.clipboard_clear_seconds)?;
        set_meta(&tx, BACKGROUND_LOCK, &settings.background_lock_seconds)?;
        Ok(tx.commit()?)
    }
}

/// Meta key: rule of new login URLs on this device (`UrlRule::name`).
const DEFAULT_URL_RULE: &str = "settings.default_url_rule";

impl Vault {
    /// This device's match rule for URLs added without an explicit rule
    /// (saved logins and CLI `--url`). Defaults to [`rs_pass_model::UrlRule::Domain`].
    /// This setting stays on the device.
    ///
    /// # Errors
    /// Storage errors.
    pub fn default_url_rule(&self) -> Result<rs_pass_model::UrlRule> {
        Ok(self
            .store
            .meta::<String>(DEFAULT_URL_RULE)?
            .and_then(|n| rs_pass_model::UrlRule::from_name(&n))
            .unwrap_or_default())
    }

    /// # Errors
    /// Storage errors.
    pub fn set_default_url_rule(&mut self, rule: rs_pass_model::UrlRule) -> Result<()> {
        set_meta(self.store.conn(), DEFAULT_URL_RULE, &rule.name())
    }
}
