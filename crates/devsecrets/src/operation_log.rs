//! Operation categories only: errors can contain document paths and references.

use crate::{Error, Format, Result};

pub(crate) fn run<T>(
    operation: &'static str,
    format: Format,
    action: impl FnOnce() -> Result<T>,
) -> Result<T> {
    tracing::debug!(operation, ?format, "dev secret operation started");
    let result = action();
    match &result {
        Ok(_) => tracing::debug!(operation, ?format, "dev secret operation succeeded"),
        Err(error) => tracing::warn!(
            operation,
            ?format,
            cause = cause(error),
            "dev secret operation failed"
        ),
    }
    result
}

fn cause(error: &Error) -> &'static str {
    match error {
        Error::Parse { .. } => "parse",
        Error::AlreadyEncrypted => "already_encrypted",
        Error::NotEncrypted => "not_encrypted",
        Error::NoRecipient => "no_recipient",
        Error::Integrity => "integrity",
        Error::UnauthenticatedRecipients => "unauthenticated_recipients",
        Error::RecipientVaultMismatch => "recipient_vault_mismatch",
        Error::PlaintextValue(_) => "plaintext_value",
        Error::Unsupported(_) => "unsupported",
        Error::Reference(_) => "reference",
        Error::Crypto(_) => "crypto",
    }
}
