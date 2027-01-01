//! Health operation outcomes without passwords, hash ranges or findings.

use crate::{Error, Result};

pub(crate) fn run<T>(operation: &'static str, action: impl FnOnce() -> Result<T>) -> Result<T> {
    tracing::debug!(operation, "health operation started");
    let result = action();
    match &result {
        Ok(_) => tracing::debug!(operation, "health operation succeeded"),
        Err(error) => tracing::warn!(operation, cause = cause(error), "health operation failed"),
    }
    result
}

fn cause(error: &Error) -> &'static str {
    match error {
        Error::Rng => "rng",
        Error::Unavailable(_) => "unavailable",
        Error::Response => "response",
    }
}
