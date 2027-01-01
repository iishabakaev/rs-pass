//! Server transport wire types, CBOR maps (`docs/tech/sync.md` § Server transport).
//! Shared by `apps/server` and `sync-client::ServerTransport`.

use minicbor::{Decode, Encode};
use rs_pass_model::{DeviceId, VaultId};

use crate::{Cursor, Result, format_error};

/// Path prefix of every route.
pub const API_PREFIX: &str = "/v1";
pub const CONTENT_TYPE: &str = "application/cbor";
/// Registration token header for creating a vault on servers that require one.
pub const REGISTRATION_HEADER: &str = "x-rs-pass-registration";
/// Largest frames payload a server returns in one [`LogChunk`].
pub const MAX_CHUNK: usize = 32 * 1024 * 1024;
pub const NONCE_LEN: usize = 32;
pub const TOKEN_LEN: usize = 32;

pub mod account_discovery;
pub mod sharing;
pub mod web_vault;

/// Log position on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Head {
    #[n(0)]
    pub seq: u64,
    #[n(1)]
    #[cbor(with = "minicbor::bytes")]
    pub hash: [u8; 32],
}

impl From<Cursor> for Head {
    fn from(c: Cursor) -> Self {
        Self {
            seq: c.seq,
            hash: c.hash,
        }
    }
}

impl From<Head> for Cursor {
    fn from(h: Head) -> Self {
        Self {
            seq: h.seq,
            hash: h.hash,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct ChallengeRequest {
    #[n(0)]
    pub device_id: DeviceId,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Challenge {
    #[n(0)]
    #[cbor(with = "minicbor::bytes")]
    pub nonce: [u8; NONCE_LEN],
    /// Unix milliseconds.
    #[n(1)]
    pub expires_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct SessionRequest {
    #[n(0)]
    pub device_id: DeviceId,
    #[n(1)]
    #[cbor(with = "minicbor::bytes")]
    pub nonce: [u8; NONCE_LEN],
    /// Device key, purpose `challenge`, over [`login_message`].
    #[n(2)]
    #[cbor(with = "minicbor::bytes")]
    pub signature: [u8; 64],
    /// `DeviceCert` CBOR, needed while the server does not know the device yet.
    #[n(3)]
    #[cbor(with = "minicbor::bytes")]
    pub cert: Option<Vec<u8>>,
}

/// Bearer token for one (vault, device). Not printed by `Debug`.
#[derive(Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Session {
    #[n(0)]
    #[cbor(with = "minicbor::bytes")]
    pub token: [u8; TOKEN_LEN],
    /// Unix milliseconds.
    #[n(1)]
    pub expires_ms: u64,
}

impl core::fmt::Debug for Session {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Session")
            .field("expires_ms", &self.expires_ms)
            .finish_non_exhaustive()
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.token);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct DeviceHead {
    #[n(0)]
    pub device_id: DeviceId,
    #[n(1)]
    pub head: Head,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Heads {
    #[n(0)]
    pub devices: Vec<DeviceHead>,
    /// Per-vault sequence number of the newest stored frame.
    #[n(1)]
    pub vault_seq: u64,
}

/// Usage and configured limits of one authenticated vault (`GET vaults/{vault}/usage`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct VaultUsage {
    /// Stored log frames plus the current join file, excluding database overhead.
    #[n(0)]
    pub stored_bytes: u64,
    #[n(1)]
    pub quota_bytes: u64,
    /// All registered devices, including revoked devices and devices without log frames.
    #[n(2)]
    pub device_count: u64,
    #[n(3)]
    pub device_limit: u64,
}

/// Answer to a log read after `seq`.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct LogChunk {
    /// Newest frame on the server; may be beyond this chunk.
    #[n(0)]
    pub head: Head,
    /// Raw frame 1 (device certificate); empty when reading from the start.
    #[n(1)]
    #[cbor(with = "minicbor::bytes")]
    pub first: Vec<u8>,
    /// Raw frames after the requested seq, in order, at most [`MAX_CHUNK`] bytes (always at
    /// least one frame if any exists).
    #[n(2)]
    #[cbor(with = "minicbor::bytes")]
    pub frames: Vec<u8>,
    /// Authenticated by an independently verified checkpoint when resuming a compacted log.
    #[n(3)]
    pub base: Option<Head>,
}

/// Reclaim this session device's prefix after checking the vault's current receipts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct PruneRequest {
    #[n(0)]
    pub checkpoint: crate::CheckpointRef,
    #[n(1)]
    pub expected: Head,
}

/// Initialize an empty replica from the original certificate and an authorized retained base.
#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
pub struct SeedLogRequest {
    #[n(0)]
    #[cbor(with = "minicbor::bytes")]
    pub first: Vec<u8>,
    #[n(1)]
    pub proof: crate::RetainedProof,
    #[n(2)]
    pub base: Head,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct PushRequest {
    /// Head the client built its frames on.
    #[n(0)]
    pub expected: Head,
    #[n(1)]
    #[cbor(with = "minicbor::bytes")]
    pub frames: Vec<u8>,
}

/// Original signed frames forwarded by another authenticated device in this vault.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct MirrorRequest {
    #[n(0)]
    pub push: PushRequest,
    #[n(1)]
    #[cbor(with = "minicbor::bytes")]
    pub certificate: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct PushResponse {
    #[n(0)]
    pub head: Head,
}

/// One log read by a member device (`docs/tech/machine-secrets.md` § Access audit).
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct AuditEntry {
    /// Unix milliseconds.
    #[n(0)]
    pub at_ms: u64,
    /// Device that read.
    #[n(1)]
    pub device_id: DeviceId,
    /// Its member (certificate user id; none = the vault creator).
    #[n(2)]
    #[cbor(with = "minicbor::bytes")]
    pub user_id: Option<[u8; 16]>,
    /// Client IP as the server saw it.
    #[n(3)]
    pub ip: String,
    /// Log that was read and the frames served (`after` < seq ≤ `until`).
    #[n(4)]
    pub log_device: DeviceId,
    #[n(5)]
    pub after: u64,
    #[n(6)]
    pub until: u64,
    /// Item ids of the records in those frames (titles stay encrypted).
    #[n(7)]
    pub items: Vec<rs_pass_model::ItemId>,
}

/// `GET vaults/{vault}/audit?after=<ms>&limit=<n>`, oldest first.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct AuditPage {
    #[n(0)]
    pub entries: Vec<AuditEntry>,
}

/// Error response body.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct ErrorBody {
    #[n(0)]
    pub code: ErrorCode,
    /// Current head, with [`ErrorCode::Diverged`].
    #[n(1)]
    pub head: Option<Head>,
}

/// Machine-readable error, stable across versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode)]
#[cbor(index_only)]
#[non_exhaustive]
pub enum ErrorCode {
    #[n(0)]
    Invalid,
    #[n(1)]
    NotFound,
    #[n(2)]
    Unauthorized,
    #[n(3)]
    Forbidden,
    #[n(4)]
    Revoked,
    #[n(5)]
    Diverged,
    #[n(6)]
    JoinConflict,
    #[n(7)]
    RegistrationRequired,
    #[n(8)]
    Quota,
    #[n(9)]
    TooLarge,
    #[n(10)]
    RateLimited,
    #[n(11)]
    Internal,
}

impl ErrorCode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Invalid => "invalid",
            Self::NotFound => "not_found",
            Self::Unauthorized => "unauthorized",
            Self::Forbidden => "forbidden",
            Self::Revoked => "revoked",
            Self::Diverged => "diverged",
            Self::JoinConflict => "join_conflict",
            Self::RegistrationRequired => "registration_required",
            Self::Quota => "quota",
            Self::TooLarge => "too_large",
            Self::RateLimited => "rate_limited",
            Self::Internal => "internal",
        }
    }
}

impl core::fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Bytes a device signs (purpose `challenge`) to log in.
#[must_use]
pub fn login_message(vault_id: VaultId, device_id: DeviceId, nonce: &[u8; NONCE_LEN]) -> Vec<u8> {
    [
        b"rs-pass server login v1".as_slice(),
        vault_id.as_bytes(),
        device_id.as_bytes(),
        nonce,
    ]
    .concat()
}

/// # Errors
/// Never in practice (encoding into a `Vec` cannot fail); [`crate::Error::Format`] otherwise.
pub fn encode<T: Encode<()>>(value: &T) -> Result<Vec<u8>> {
    minicbor::to_vec(value).map_err(|_| format_error("server message", "cannot encode"))
}

/// # Errors
/// [`crate::Error::Format`] on malformed CBOR or missing fields.
pub fn decode<'b, T: Decode<'b, ()>>(bytes: &'b [u8]) -> Result<T> {
    minicbor::decode(bytes).map_err(|_| format_error("server message", "invalid CBOR"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_debug_hides_token() {
        let session = Session {
            token: [0xAB; TOKEN_LEN],
            expires_ms: 1,
        };
        assert!(!format!("{session:?}").contains("171"));
    }
}
