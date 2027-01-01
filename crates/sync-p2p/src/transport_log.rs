//! Transport outcomes only; peer error descriptions can contain network addresses.

use rs_pass_sync_client::{Error, Result};

pub(crate) fn run<T>(operation: &'static str, action: impl FnOnce() -> Result<T>) -> Result<T> {
    started(operation);
    let result = action();
    finished(operation, &result);
    result
}

pub(crate) fn started(operation: &'static str) {
    tracing::debug!(operation, "P2P transport operation started");
}

pub(crate) fn finished<T>(operation: &'static str, result: &Result<T>) {
    match result {
        Ok(_) => tracing::debug!(operation, "P2P transport operation succeeded"),
        Err(error) => tracing::warn!(
            operation,
            cause = cause(error),
            "P2P transport operation failed"
        ),
    }
}

fn cause(error: &Error) -> &'static str {
    match error {
        Error::Peer { .. } => "peer",
        Error::Proto(_) => "proto",
        // The client enum is non-exhaustive; future variants must also discard payloads.
        _ => "client",
    }
}
