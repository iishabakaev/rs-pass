//! Trash lifecycle outcomes without item, history or storage data.

use crate::Result;
use crate::members::operation_log::cause;

pub(super) fn run<T>(operation: &'static str, action: impl FnOnce() -> Result<T>) -> Result<T> {
    tracing::debug!(operation, "trash operation started");
    let result = action();
    match &result {
        Ok(_) => tracing::debug!(operation, "trash operation succeeded"),
        Err(error) => tracing::warn!(operation, cause = cause(error), "trash operation failed"),
    }
    result
}
