//! Password and passphrase generation, strength estimate (`zxcvbn`).

mod operation_log;
mod passphrase;
mod password;
mod rng;
#[cfg(feature = "site-rules")]
mod site_rules;
mod strength;

pub use passphrase::{PassphraseRules, passphrase};
pub use password::{PasswordRules, password};
#[cfg(feature = "site-rules")]
pub use site_rules::SitePasswordRules;
pub use strength::{Strength, strength};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    #[error("OS random generator failed")]
    Rng,
    #[error("invalid rules: {0}")]
    Rules(&'static str),
}

pub type Result<T, E = Error> = core::result::Result<T, E>;
