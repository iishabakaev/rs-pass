//! Fixed categories only: I/O descriptions and handshake fields can contain private data.

use std::io::ErrorKind;

use crate::Error;

pub(crate) fn failed(operation: &'static str, error: &Error) {
    tracing::warn!(operation, cause = cause(error), "bridge operation failed");
}

pub(crate) fn cause(error: &Error) -> &'static str {
    match error {
        Error::Io(error) => match error.kind() {
            ErrorKind::NotFound => "not_found",
            ErrorKind::ConnectionRefused => "connection_refused",
            ErrorKind::PermissionDenied => "permission_denied",
            ErrorKind::AddrInUse => "address_in_use",
            ErrorKind::WouldBlock | ErrorKind::TimedOut => "timeout",
            _ => "io",
        },
        Error::FrameTooLarge(_) => "frame_too_large",
        Error::Truncated => "truncated",
        Error::Json(_) => "json",
        Error::InvalidKey => "invalid_key",
        Error::Rng => "rng",
        Error::UnexpectedHandshake => "unexpected_handshake",
        Error::UnsupportedVersion(_) => "unsupported_version",
        Error::BadProof => "bad_proof",
        Error::Rejected => "rejected",
    }
}
