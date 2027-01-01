//! Logs, error codes and the diagnostic report of the rs-pass binaries
//! (`docs/tech/diagnostics.md`). No UI types: the CLI, desktop app and native host share it.

#[cfg(feature = "archive")]
pub mod archive;
pub mod autofill;
#[cfg(feature = "core-errors")]
mod cause;
mod code;
#[cfg(feature = "logs")]
pub mod logs;
#[cfg(feature = "report")]
mod report;

pub use code::{Cause, Code, Component, Step};
#[cfg(feature = "report")]
pub use report::Report;
