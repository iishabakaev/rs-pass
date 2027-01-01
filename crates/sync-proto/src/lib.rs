//! Sync protocol, transport-agnostic and I/O-free (`docs/tech/sync.md`):
//! per-field clocks and merge, device certificates, signed append-only device logs,
//! folder join file.

pub mod activity;
pub mod admin;
mod cert;
mod checkpoint;
mod clock;
mod frame;
mod join;
mod log;
pub mod membership;
mod revoke;
pub mod sealed_record;
pub mod server;
pub mod service;
mod tail;
pub mod v2;
mod verified;
// merge-side modules
mod fields;
pub mod hotp;
mod merge;
mod state;

pub use clock::{FieldId, FieldStamp, ItemClocks, Stamp};
pub use merge::{Conflict, Entry, MergeOutcome, merge};
pub use state::ItemState;
// log-side modules
pub use cert::{DeviceCert, DeviceLabel};
pub use checkpoint::{
    AckQuorum, Checkpoint, CheckpointAck, CheckpointHead, CheckpointRef, RetainedProof,
};
pub use frame::{Frame, Payload, SignedRecord};
pub use join::{JoinInfo, RetiredKeys};
pub use log::{
    Cursor, LogRead, append_frame, compact_log, complete_log_len, log_header, read_anchored_log,
    read_log, seed_log,
};
pub use membership::Authority;
pub use revoke::DeviceRevocation;
pub use tail::{continue_log, decode_frames, frame_cursor, split_frames};
pub use verified::Verified;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Malformed bytes. Reason gives structure or position, never content.
    #[error("malformed {what}: {reason}")]
    Format { what: &'static str, reason: String },
    #[error("states belong to different items")]
    ItemMismatch,
    #[error("signature or certificate check failed")]
    Signature,
    #[error("log is shorter than already seen (rollback)")]
    Rollback,
    /// The supplied anchor predates the retained log. An authenticated checkpoint is needed.
    #[error("log requires a checkpoint (retained base sequence {})", .0.seq)]
    Pruned(Cursor),
    #[error("log diverges from already seen history (fork)")]
    Fork,
    /// Written by a newer rs-pass: a newer envelope version, payload kind or variant
    /// (`docs/tech/formats.md`).
    #[error("{0} made by a newer version of rs-pass")]
    NewerFormat(&'static str),
    #[error(transparent)]
    Crypto(#[from] rs_pass_crypto::Error),
    #[error(transparent)]
    Model(#[from] rs_pass_model::Error),
}

pub type Result<T, E = Error> = core::result::Result<T, E>;

/// A decode failure: an unknown enum variant means a newer writer (new frame kind,
/// membership operation, item kind), anything else malformed bytes.
pub(crate) fn decode_error(what: &'static str, e: &minicbor::decode::Error) -> Error {
    if e.is_unknown_variant() {
        Error::NewerFormat(what)
    } else {
        format_error(what, "invalid CBOR")
    }
}

/// Envelope version `found` (absent = 1) above `known`: [`Error::NewerFormat`].
pub(crate) fn check_version(what: &'static str, found: Option<u32>, known: u32) -> Result<()> {
    if found.unwrap_or(1) > known {
        return Err(Error::NewerFormat(what));
    }
    Ok(())
}

pub(crate) fn format_error(what: &'static str, reason: impl Into<String>) -> Error {
    Error::Format {
        what,
        reason: reason.into(),
    }
}
