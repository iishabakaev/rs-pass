//! Explicit wire-error mapping; log input must match a complete known code.

use rs_pass_diagnostics::{Cause, Code, Component, Step};
use rs_pass_sync_proto::server::ErrorCode;

const API_ERRORS: [ErrorCode; 12] = [
    ErrorCode::Invalid,
    ErrorCode::NotFound,
    ErrorCode::Unauthorized,
    ErrorCode::Forbidden,
    ErrorCode::Revoked,
    ErrorCode::Diverged,
    ErrorCode::JoinConflict,
    ErrorCode::RegistrationRequired,
    ErrorCode::Quota,
    ErrorCode::TooLarge,
    ErrorCode::RateLimited,
    ErrorCode::Internal,
];

pub(crate) const fn api(error: ErrorCode) -> Code {
    let reason = match error {
        ErrorCode::Invalid => "INVALID",
        ErrorCode::NotFound => "NOTFOUND",
        ErrorCode::Unauthorized => "UNAUTHORIZED",
        ErrorCode::Forbidden => "FORBIDDEN",
        ErrorCode::Revoked => "REVOKED",
        ErrorCode::Diverged => "DIVERGED",
        ErrorCode::JoinConflict => "JOINCONFLICT",
        ErrorCode::RegistrationRequired => "REGISTRATION",
        ErrorCode::Quota => "QUOTA",
        ErrorCode::TooLarge => "TOOLARGE",
        ErrorCode::RateLimited => "RATELIMITED",
        ErrorCode::Internal => "INTERNAL",
        _ => {
            return Code {
                component: Component::Server,
                step: Step::Sync,
                cause: Cause::new("SRV"),
            };
        }
    };
    Code {
        component: Component::Server,
        step: Step::Sync,
        cause: Cause::named("SRV", reason),
    }
}

pub(super) fn known(value: &str) -> Option<Code> {
    if !value.starts_with("SRV-") || value.len() > 40 {
        return None;
    }
    API_ERRORS
        .into_iter()
        .map(api)
        .find(|code| code.to_string() == value)
        .or_else(|| crate::Failure::known_code(value))
}
