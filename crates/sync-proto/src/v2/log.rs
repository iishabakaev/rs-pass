//! Complete RSPL 03 logs and raw continuations. Every cursor commits to
//! length, body and signature. A read fails as a unit on any incomplete frame.

use core::fmt;

use minicbor::bytes::{ByteArray, ByteSlice};
use rs_pass_crypto::{
    Purpose,
    signature_v2::{Signature, SigningKey},
};
use rs_pass_model::DeviceId;
use sha2::{Digest, Sha256};

use super::{CertifiedDevice, Scope, SignedRevision, VerifiedRevision, WireScope, wire};
use crate::{Error, Result, format_error, frame::MAX_BODY, server::MAX_CHUNK};

const HEADER: [u8; 5] = *b"RSPL\x03";
const CERT: u8 = 5;
const REVISION: u8 = 6;
const WHAT: &str = "v2 frame";

type WireFrame<'a> = (WireScope, DeviceId, u64, ByteArray<32>, u8, &'a ByteSlice);

/// Prefix for full logs. Continuations contain only frames.
#[must_use]
pub fn log_header() -> [u8; 5] {
    HEADER
}

/// A v2 position in one certified stream. Never use a legacy body hash here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cursor {
    seq: u64,
    hash: [u8; 32],
    cert_digest: [u8; 32],
}

impl Cursor {
    /// Before the certificate frame.
    pub const START: Self = Self {
        seq: 0,
        hash: [0; 32],
        cert_digest: [0; 32],
    };

    fn after(seq: u64, bytes: &[u8], certified: &CertifiedDevice) -> Self {
        Self {
            seq,
            hash: Sha256::digest(bytes).into(),
            cert_digest: certified.digest,
        }
    }

    fn check(&self, scope: &Scope, epoch: u32, certified: &CertifiedDevice) -> Result<()> {
        if epoch == 0
            || scope != certified.scope()
            || (self.seq != 0 && self.cert_digest != certified.digest)
        {
            return Err(Error::Signature);
        }
        Ok(())
    }

    fn next(&self) -> Result<u64> {
        self.seq
            .checked_add(1)
            .ok_or_else(|| format_error(WHAT, "sequence overflow"))
    }

    #[must_use]
    pub fn seq(&self) -> u64 {
        self.seq
    }

    #[must_use]
    pub fn hash(&self) -> [u8; 32] {
        self.hash
    }
}

/// Create a new frame once. Use `None` at [`Cursor::START`] to emit the
/// certified packet, then supply checked revisions. Persist the returned bytes
/// and cursor together before sending. Retries reuse those exact bytes.
///
/// # Errors
/// Wrong sequence, scope, certificate, epoch or signer, oversized frame or signing failure.
pub fn append_frame(
    scope: &Scope,
    epoch: u32,
    certified: &CertifiedDevice,
    signer: &SigningKey,
    cursor: &Cursor,
    revision: Option<&VerifiedRevision>,
) -> Result<(Vec<u8>, Cursor)> {
    cursor.check(scope, epoch, certified)?;
    certified.check_key(scope, signer)?;
    let seq = cursor.next()?;
    let (kind, packet) = match (seq, revision) {
        (1, None) => (CERT, certified.to_cbor()?),
        (1, Some(_)) | (_, None) => {
            return Err(format_error(WHAT, "expected certificate only at frame 1"));
        }
        (_, Some(r)) => {
            if r.scope() != scope || r.epoch() != epoch || r.cert_digest() != certified.digest {
                return Err(Error::Signature);
            }
            (REVISION, r.to_cbor()?)
        }
    };
    let body = (
        scope,
        certified.device_id(),
        seq,
        ByteArray::from(cursor.hash),
        kind,
        wire::bytes(&packet),
    );
    let len = minicbor::len(body);
    if len > MAX_BODY {
        return Err(format_error(WHAT, "body exceeds 16 MiB"));
    }
    let mut bytes = Vec::with_capacity(4 + len + Signature::LEN);
    let len = u32::try_from(len).map_err(|_| format_error(WHAT, "length overflow"))?;
    bytes.extend_from_slice(&len.to_le_bytes());
    minicbor::encode(body, &mut bytes).map_err(|_| format_error(WHAT, "cannot encode"))?;
    let signature = wire::sign(signer, certified.signer(), Purpose::LogFrame, &bytes[4..])?;
    bytes.extend_from_slice(signature.as_bytes());
    let next = Cursor::after(seq, &bytes, certified);
    Ok((bytes, next))
}

/// An authenticated frame borrowing the original bytes for forwarding or retry.
pub struct Frame<'a> {
    raw: &'a [u8],
    cursor: Cursor,
    revision: Option<VerifiedRevision>,
}

impl fmt::Debug for Frame<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Frame")
            .field("seq", &self.cursor.seq)
            .field("revision", &self.revision)
            .finish_non_exhaustive()
    }
}

impl<'a> Frame<'a> {
    #[must_use]
    pub fn as_bytes(&self) -> &'a [u8] {
        self.raw
    }

    #[must_use]
    pub fn cursor(&self) -> Cursor {
        self.cursor
    }

    /// Absent only for the initial certificate.
    #[must_use]
    pub fn revision(&self) -> Option<&VerifiedRevision> {
        self.revision.as_ref()
    }

    fn read(
        input: &'a [u8],
        scope: &Scope,
        epoch: u32,
        certified: &CertifiedDevice,
        cursor: &Cursor,
    ) -> Result<(Self, &'a [u8])> {
        let truncated = || format_error(WHAT, "truncated frame");
        let (prefix, rest) = input.split_first_chunk::<4>().ok_or_else(truncated)?;
        let len = usize::try_from(u32::from_le_bytes(*prefix))
            .map_err(|_| format_error(WHAT, "length overflow"))?;
        if len > MAX_BODY {
            return Err(format_error(WHAT, "body exceeds 16 MiB"));
        }
        let (body, rest) = rest.split_at_checked(len).ok_or_else(truncated)?;
        let (signature, rest) = rest
            .split_first_chunk::<{ Signature::LEN }>()
            .ok_or_else(truncated)?;
        let (found, device, seq, prev, kind, packet): WireFrame<'_> = wire::decode(WHAT, body)?;
        scope.check(found)?;
        if device != certified.device_id() {
            return Err(Error::Signature);
        }
        if seq != cursor.next()? || *prev != cursor.hash {
            return Err(Error::Fork);
        }
        wire::verify(
            certified.device_key(),
            certified.signer(),
            Purpose::LogFrame,
            body,
            &Signature::from_bytes(signature)?,
        )?;
        let revision = match (seq, kind) {
            (1, CERT) if certified.to_cbor()?.as_slice() == packet.as_ref() => None,
            (1, CERT) => return Err(Error::Signature),
            (1, REVISION) | (_, CERT) => return Err(format_error(WHAT, "misplaced certificate")),
            (_, REVISION) => Some(
                SignedRevision::from_cbor(packet, scope, epoch)?.verify(scope, epoch, certified)?,
            ),
            (_, k) if k > REVISION => return Err(Error::NewerFormat("frame")),
            _ => return Err(format_error(WHAT, "legacy payload kind")),
        };
        let raw = &input[..input.len() - rest.len()];
        let cursor = Cursor::after(seq, raw, certified);
        Ok((
            Self {
                raw,
                cursor,
                revision,
            },
            rest,
        ))
    }
}

/// Verified frames after the requested cursor and the resulting position.
#[derive(Debug)]
pub struct LogRead<'a> {
    pub frames: Vec<Frame<'a>>,
    pub cursor: Cursor,
}

/// Verify a complete log against an independently certified device. A known
/// cursor must be present in this exact history.
///
/// # Errors
/// Wrong header, rollback, fork, partial frame, malformed or unauthenticated data.
pub fn read_log<'a>(
    bytes: &'a [u8],
    scope: &Scope,
    epoch: u32,
    certified: &CertifiedDevice,
    known: Option<&Cursor>,
) -> Result<LogRead<'a>> {
    let known = known.copied().unwrap_or(Cursor::START);
    known.check(scope, epoch, certified)?;
    let Some(rest) = bytes.strip_prefix(&HEADER) else {
        if bytes
            .strip_prefix(b"RSPL")
            .and_then(<[u8]>::first)
            .is_some_and(|v| *v > HEADER[4])
        {
            return Err(Error::NewerFormat("log"));
        }
        return Err(format_error("log", "expected RSPL 03"));
    };
    if rest.is_empty() {
        return Err(Error::Rollback);
    }
    walk(rest, scope, epoch, certified, Cursor::START, known)
}

/// Verify a headerless transport chunk after a previously verified cursor.
/// At [`Cursor::START`] the first frame must match the pinned certificate.
///
/// # Errors
/// Wrong scope or stream, oversized chunk, fork, partial or unauthenticated frames.
pub fn continue_log<'a>(
    tail: &'a [u8],
    scope: &Scope,
    epoch: u32,
    certified: &CertifiedDevice,
    known: &Cursor,
) -> Result<LogRead<'a>> {
    known.check(scope, epoch, certified)?;
    if tail.len() > MAX_CHUNK {
        return Err(format_error("log", "chunk exceeds 32 MiB"));
    }
    walk(tail, scope, epoch, certified, *known, *known)
}

fn walk<'a>(
    mut rest: &'a [u8],
    scope: &Scope,
    epoch: u32,
    certified: &CertifiedDevice,
    mut cursor: Cursor,
    known: Cursor,
) -> Result<LogRead<'a>> {
    let mut frames = Vec::new();
    while !rest.is_empty() {
        let (frame, remaining) = Frame::read(rest, scope, epoch, certified, &cursor)?;
        rest = remaining;
        cursor = frame.cursor;
        if cursor.seq == known.seq && cursor != known {
            return Err(Error::Fork);
        }
        if cursor.seq > known.seq {
            frames.push(frame);
        }
    }
    if cursor.seq < known.seq {
        return Err(Error::Rollback);
    }
    Ok(LogRead { frames, cursor })
}
