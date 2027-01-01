//! OTP setup outcomes without seeds, labels, images or one-time codes.

use crate::{Error, Result};

pub(crate) fn run<T>(operation: &'static str, action: impl FnOnce() -> Result<T>) -> Result<T> {
    tracing::debug!(operation, "OTP operation started");
    let result = action();
    match &result {
        Ok(_) => tracing::debug!(operation, "OTP operation succeeded"),
        Err(error) => tracing::warn!(operation, cause = cause(error), "OTP operation failed"),
    }
    result
}

fn cause(error: &Error) -> &'static str {
    match error {
        Error::InvalidUri => "invalid_uri",
        Error::InvalidSecret => "invalid_secret",
        Error::NoQrCode => "no_qr_code",
        Error::HotpRequiresConsumption => "hotp_requires_consumption",
        Error::CounterExhausted => "counter_exhausted",
    }
}
