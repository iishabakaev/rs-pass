//! Fixed categories only: endpoint and protocol errors can contain addresses.

use crate::{Error, Result};

pub(crate) fn run<T>(operation: &'static str, action: impl FnOnce() -> Result<T>) -> Result<T> {
    tracing::debug!(operation, "P2P pairing operation started");
    let result = action();
    match &result {
        Ok(_) => tracing::debug!(operation, "P2P pairing operation succeeded"),
        Err(error) => tracing::warn!(
            operation,
            cause = cause(error),
            "P2P pairing operation failed"
        ),
    }
    result
}

pub(crate) fn approval(approved: bool) {
    let outcome = if approved { "approved" } else { "denied" };
    tracing::debug!(
        operation = "wait_pairing",
        outcome,
        "P2P pairing approval decided"
    );
}

fn cause(error: &Error) -> &'static str {
    match error {
        Error::Start(_) => "start",
        Error::Connect(_) => "connect",
        Error::Protocol(_) => "protocol",
        Error::Pairing(_) => "pairing",
        Error::PeerContactRequired => "peer_contact_required",
        Error::Timeout => "timeout",
        Error::Proto(_) => "proto",
        Error::Crypto(_) => "crypto",
    }
}
