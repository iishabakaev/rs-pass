//! A signal must be visible even during synchronous re-encryption and file replacement,
//! when no async signal driver is being polled. The CLI runs one foreground command.
#![expect(
    unsafe_code,
    reason = "POSIX sigaction for a synchronous cancellation flag"
)]

use std::io;
use std::mem::MaybeUninit;
use std::sync::atomic::Ordering;

use nix::libc;

extern "C" fn cancel(_: libc::c_int) {
    super::CANCELLED.store(true, Ordering::SeqCst);
}

pub(super) struct Handler {
    signal: libc::c_int,
    previous: MaybeUninit<libc::sigaction>,
}

impl Handler {
    pub(super) fn install(signal: libc::c_int) -> io::Result<Self> {
        let mut action = MaybeUninit::<libc::sigaction>::zeroed();
        let mut previous = MaybeUninit::uninit();
        let ptr = action.as_mut_ptr();
        // SAFETY: ptr points into live, aligned, exclusive sigaction storage. libc maps
        // sa_handler to the sa_sigaction slot. Zero flags select the one-int C ABI.
        // sigemptyset initializes the mask in place. The handler and flag are static,
        // and the sole operation is a lock-free atomic store, with no unwind or I/O.
        unsafe {
            (&raw mut (*ptr).sa_sigaction).write(cancel as *const () as libc::sighandler_t);
            if libc::sigemptyset(&raw mut (*ptr).sa_mask) == -1 {
                return Err(io::Error::last_os_error());
            }
        }
        // SAFETY: POSIX sigaction copies the initialized disposition above and writes
        // the prior disposition into disjoint, aligned output storage on success. Neither
        // pointer is retained. Keep the saved representation opaque for restoration.
        if unsafe { libc::sigaction(signal, ptr, previous.as_mut_ptr()) } == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { signal, previous })
    }
}

impl Drop for Handler {
    fn drop(&mut self) {
        // SAFETY: install saved this disposition for this exact signal. No other CLI
        // command runs concurrently or unloads handlers. sigaction copies it while
        // self is live, and a null old-action pointer requests no output.
        unsafe { libc::sigaction(self.signal, self.previous.as_ptr(), std::ptr::null_mut()) };
    }
}
