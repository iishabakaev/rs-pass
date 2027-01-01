//! Desktop Windows Hello verification, parented to the requesting app's window.
#![expect(
    unsafe_code,
    reason = "WinRT desktop interop for an explicitly borrowed HWND"
)]

use std::{sync::mpsc, time::Duration};

use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use windows::Security::Credentials::UI::{
    UserConsentVerificationResult, UserConsentVerifier, UserConsentVerifierAvailability,
};
use windows::Win32::Foundation::HWND;
use windows::Win32::System::WinRT::IUserConsentVerifierInterop;
use windows::core::{HSTRING, factory};
use windows_future::IAsyncOperation;

type Operation = IAsyncOperation<UserConsentVerificationResult>;

/// Checks both the desktop interop interface and the configured Hello verifier.
#[must_use]
pub fn available() -> bool {
    factory::<UserConsentVerifier, IUserConsentVerifierInterop>().is_ok()
        && UserConsentVerifier::CheckAvailabilityAsync().and_then(|op| op.join())
            == Ok(UserConsentVerifierAvailability::Available)
}

#[derive(Debug)]
pub struct Verification {
    operation: Operation,
    answer: mpsc::Receiver<bool>,
}

/// Start on the owning window thread, using the Win32 desktop API.
pub fn request(window: &impl HasWindowHandle, reason: &str) -> Option<Verification> {
    let window = window.window_handle().ok()?;
    let RawWindowHandle::Win32(handle) = window.as_raw() else {
        return None;
    };
    let verifier = factory::<UserConsentVerifier, IUserConsentVerifierInterop>().ok()?;
    // SAFETY: HasWindowHandle borrows a live Win32 HWND for this call. The reason is an
    // owned HSTRING, and Operation is the IAsyncOperation<UserConsentVerificationResult>
    // interface explicitly required by RequestVerificationForWindowAsync.
    let operation: Operation = unsafe {
        verifier.RequestVerificationForWindowAsync(
            HWND(handle.hwnd.get() as *mut _),
            &HSTRING::from(reason),
        )
    }
    .ok()?;
    let (send, answer) = mpsc::channel();
    let pending = Verification { operation, answer };
    pending
        .operation
        .when(move |result| {
            let _ = send.send(result == Ok(UserConsentVerificationResult::Verified));
        })
        .ok()?;
    Some(pending)
}

impl Verification {
    /// Wait off the UI thread. A late completion can only reach the discarded receiver.
    #[must_use]
    pub fn wait(self, timeout: Duration) -> bool {
        self.answer.recv_timeout(timeout).unwrap_or(false)
    }
}

impl Drop for Verification {
    fn drop(&mut self) {
        let _ = self.operation.Cancel();
    }
}
