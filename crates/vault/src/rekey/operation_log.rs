//! Account-wide outcomes without paths, keys or succession data.

use crate::members::operation_log::cause;
use crate::{Rekeyed, Result};

pub(super) fn run(action: impl FnOnce() -> Result<Rekeyed>) -> Result<Rekeyed> {
    let operation = "rekey_account";
    tracing::debug!(operation, "account rekey started");
    let result = action();
    match &result {
        Ok(rekeyed) if rekeyed.complete() => {
            tracing::debug!(operation, "account rekey succeeded");
        }
        Ok(rekeyed) => partial(rekeyed),
        Err(error) => {
            tracing::warn!(operation, cause = cause(error), "account rekey failed");
        }
    }
    result
}

fn partial(rekeyed: &Rekeyed) {
    let operation = "rekey_account";
    for skipped in &rekeyed.not_rekeyed {
        tracing::warn!(
            operation,
            cause = cause(&skipped.error),
            "account rekey vault skipped"
        );
    }
    for error in rekeyed
        .switched
        .iter()
        .filter_map(|v| v.rotation_error.as_ref())
    {
        tracing::warn!(
            operation,
            cause = cause(error),
            "account rekey rotation failed"
        );
    }
    tracing::warn!(operation, "account rekey partially completed");
}
