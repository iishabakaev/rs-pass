//! Native, one-shot user verification. No vault keys or device credentials are stored.

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::{available, verify};

#[cfg(windows)]
mod hello;
#[cfg(windows)]
pub use hello::{Verification, available, request};

#[cfg(not(any(target_os = "macos", windows)))]
#[must_use]
pub const fn available() -> bool {
    false
}
