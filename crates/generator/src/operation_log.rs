//! Generation outcomes without rules, generated secrets or strength estimates.

use crate::{Error, Result};

pub(crate) fn run<T>(operation: &'static str, action: impl FnOnce() -> Result<T>) -> Result<T> {
    tracing::debug!(operation, "generator operation started");
    let result = action();
    match &result {
        Ok(_) => tracing::debug!(operation, "generator operation succeeded"),
        Err(error) => tracing::warn!(
            operation,
            cause = cause(error),
            "generator operation failed"
        ),
    }
    result
}

fn cause(error: &Error) -> &'static str {
    match error {
        Error::Rng => "rng",
        Error::Rules(_) => "rules",
    }
}
