//! Machine identity lifecycle outcomes without token, member or cache data.

use crate::Result;
use crate::members::operation_log::cause;

pub(super) fn run<T>(operation: &'static str, action: impl FnOnce() -> Result<T>) -> Result<T> {
    tracing::debug!(operation, "service account operation started");
    let result = action();
    match &result {
        Ok(_) => tracing::debug!(operation, "service account operation succeeded"),
        Err(error) => tracing::warn!(
            operation,
            cause = cause(error),
            "service account operation failed"
        ),
    }
    result
}
