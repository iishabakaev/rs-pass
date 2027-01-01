//! Item history outcomes without item, revision or storage data.

use crate::Result;
use crate::members::operation_log::cause;

pub(super) fn run<T>(operation: &'static str, action: impl FnOnce() -> Result<T>) -> Result<T> {
    tracing::debug!(operation, "item history operation started");
    let result = action();
    match &result {
        Ok(_) => tracing::debug!(operation, "item history operation succeeded"),
        Err(error) => tracing::warn!(
            operation,
            cause = cause(error),
            "item history operation failed"
        ),
    }
    result
}
