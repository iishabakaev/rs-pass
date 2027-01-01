//! Conversion categories only; source bytes, items and error details stay out of logs.

use crate::{Error, Format, Result};

pub(crate) fn run<T>(
    operation: &'static str,
    format: Format,
    action: impl FnOnce() -> Result<T>,
) -> Result<T> {
    tracing::debug!(operation, ?format, "conversion started");
    let result = action();
    match &result {
        Ok(_) => tracing::debug!(operation, ?format, "conversion succeeded"),
        Err(error) => tracing::warn!(
            operation,
            ?format,
            cause = cause(error),
            "conversion failed"
        ),
    }
    result
}

fn cause(error: &Error) -> &'static str {
    match error {
        Error::Parse { .. } => "parse",
        Error::Unsupported { .. } => "unsupported",
        Error::PasswordRequired(_) => "password_required",
        Error::WrongPassword => "wrong_password",
        Error::KdfLimit(_) => "kdf_limit",
        Error::Crypto(_) => "crypto",
        Error::Model(_) => "model",
    }
}
