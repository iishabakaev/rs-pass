//! `LocalAuthentication` performs the check in a fresh context with no unlock reuse.
#![expect(
    unsafe_code,
    reason = "typed Objective-C calls into LocalAuthentication"
)]

use std::{sync::mpsc, time::Duration};

use block2::RcBlock;
use objc2::runtime::Bool;
use objc2_foundation::{NSError, NSString};
use objc2_local_authentication::{LAContext, LAPolicy};

const POLICY: LAPolicy = LAPolicy::DeviceOwnerAuthenticationWithBiometrics;

/// Checks enrollment without presenting a prompt.
#[must_use]
pub fn available() -> bool {
    // SAFETY: LAContext supports ordinary initialization and this policy on macOS. The
    // owned instance remains live during the synchronous call, outside any reply block.
    unsafe { LAContext::new().canEvaluatePolicy_error(POLICY).is_ok() }
}

/// Evaluates a fresh Touch ID prompt. Rejection, cancellation and timeout deny the request.
#[must_use]
pub fn verify(reason: &str, timeout: Duration) -> bool {
    if reason.is_empty() {
        return false;
    }
    let (send, recv) = mpsc::channel();
    let reply = RcBlock::new(move |success: Bool, _: *mut NSError| {
        let _ = send.send(success.as_bool());
    });
    let reason = NSString::from_str(reason);
    // SAFETY: initialization takes no arguments. The retained context lives until the reply
    // or invalidation, on this worker; no other thread accesses this Rust reference.
    let context = unsafe { LAContext::new() };
    // SAFETY: pass a supported policy and a live, nonempty reason. LocalAuthentication copies the reply
    // block for asynchronous use. Its only capture is a Send + Sync channel sender; it
    // neither retains nor dereferences the NSError pointer passed on the framework queue.
    unsafe {
        context.setLocalizedFallbackTitle(Some(&NSString::from_str("")));
        context.evaluatePolicy_localizedReason_reply(POLICY, &reason, &reply);
    }
    let verified = recv.recv_timeout(timeout).unwrap_or(false);
    // SAFETY: this is the same retained context used for the request, outside its reply.
    unsafe { context.invalidate() };
    verified
}
