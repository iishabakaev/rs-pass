//! Values whose signatures this crate checked where the bytes arrived (log reads), so a
//! receiver can rely on that one strict check (`docs/tech/crypto.md` § Signatures).

use core::ops::Deref;

use crate::{Frame, Payload, SignedRecord};

/// Checked by this crate: a frame accepted by [`crate::read_log`] or [`crate::continue_log`]
/// (frame signature by its device, record signature by the same device key), or a part of
/// one. Only this crate builds it:
///
/// ```compile_fail
/// use rs_pass_sync_proto::Verified;
/// let _named: Option<Verified<()>> = None;
/// let forged = Verified(()); // private field
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified<T>(T);

impl<T> Verified<T> {
    pub(crate) fn new(value: T) -> Self {
        Self(value)
    }

    #[must_use]
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> Deref for Verified<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

impl Verified<Frame> {
    /// The record this frame carries, if any.
    #[must_use]
    pub fn record(&self) -> Option<Verified<SignedRecord>> {
        match &self.0.payload {
            Payload::Record(signed) => Some(Verified(signed.clone())),
            _ => None,
        }
    }

    /// As [`Self::record`], without a copy.
    #[must_use]
    pub fn into_record(self) -> Option<Verified<SignedRecord>> {
        match self.0.payload {
            Payload::Record(signed) => Some(Verified(signed)),
            _ => None,
        }
    }
}
