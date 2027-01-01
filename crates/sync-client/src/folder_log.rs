//! Fixed categories only; filesystem and protocol error payloads stay private.

use crate::{Error, Result};

pub(crate) fn run<T>(operation: &'static str, action: impl FnOnce() -> Result<T>) -> Result<T> {
    tracing::debug!(operation, "folder transport operation started");
    let result = action();
    match &result {
        Ok(_) => tracing::debug!(operation, "folder transport operation succeeded"),
        Err(error) => tracing::warn!(
            operation,
            cause = cause(error),
            "folder transport operation failed"
        ),
    }
    result
}

fn cause(error: &Error) -> &'static str {
    match error {
        Error::Io { .. } => "io",
        Error::Diverged { .. } => "diverged",
        Error::JoinExists => "join_exists",
        Error::RetentionChanged => "retention_changed",
        Error::Proto(_) => "proto",
        Error::ServerUrl => "server_url",
        Error::ShareLink => "share_link",
        Error::TlsSetup => "tls_setup",
        Error::Http { .. } => "http",
        Error::Unauthorized => "unauthorized",
        Error::Revoked => "revoked",
        Error::ServerDiverged(_) => "server_diverged",
        Error::Server { .. } => "server",
        Error::Peer { .. } => "peer",
        Error::Watch(_) => "watch",
    }
}
