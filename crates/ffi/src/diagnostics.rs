//! Rust-owned, bounded diagnostics for the native providers; no free-form error text.

use std::path::Path;

/// The code shown by providers and reconstructed in reports. Unknown tokens are rejected.
#[must_use]
#[uniffi::export]
pub fn autofill_failure_code(
    provider: &str,
    step: &str,
    cause: &str,
    status: Option<i32>,
) -> Option<String> {
    rs_pass_diagnostics::autofill::failure_code(provider, step, cause, status)
}

/// Records a provider failure using the allowlisted tokens in `docs/tech/diagnostics.md`.
/// Invalid input, a busy store and I/O errors are ignored; autofill must still complete.
#[uniffi::export]
pub fn record_autofill_failure(
    data_dir: &str,
    provider: &str,
    step: &str,
    cause: &str,
    status: Option<i32>,
) {
    rs_pass_diagnostics::autofill::record(Path::new(data_dir), provider, step, cause, status);
}
