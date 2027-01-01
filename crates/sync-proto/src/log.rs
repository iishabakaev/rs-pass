//! Append-only device log: `"RSPL" || 0x01 || frame*`, `docs/tech/sync.md` § Folder transport.

mod compacted;
pub use compacted::{compact_log, complete_log_len, seed_log};

use rs_pass_crypto::SigningKey;
use rs_pass_model::{DeviceId, VaultId};

use crate::frame::{MAX_BODY, SIG_LEN, body_hash, verify_body};
use crate::membership::Authority;
use crate::{DeviceCert, Error, Frame, Payload, Result, Verified, format_error};

const HEADER: [u8; 5] = *b"RSPL\x01";

/// `bytes` after the header. [`Error::NewerFormat`] for a later version byte.
pub(crate) fn strip_header(bytes: &[u8]) -> Result<&[u8]> {
    if let Some(rest) = bytes.strip_prefix(&HEADER) {
        return Ok(rest);
    }
    match bytes.strip_prefix(&HEADER[..4]).and_then(<[u8]>::first) {
        Some(v) if *v > HEADER[4] => Err(Error::NewerFormat("log")),
        _ => Err(format_error("log", "missing RSPL v1 header")),
    }
}

/// Bytes that start every log file.
#[must_use]
pub fn log_header() -> [u8; 5] {
    HEADER
}

/// Position in a device log: last frame seen and its body hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, minicbor::Encode, minicbor::Decode)]
pub struct Cursor {
    #[n(0)]
    pub seq: u64,
    #[n(1)]
    #[cbor(with = "minicbor::bytes")]
    pub hash: [u8; 32],
}

impl Cursor {
    /// Before the first frame.
    pub const START: Self = Self {
        seq: 0,
        hash: [0; 32],
    };
}

/// Result of [`read_log`].
#[derive(Debug, Clone)]
pub struct LogRead {
    /// Device certificate (frame 1); `None` while the log has no complete frame.
    pub cert: Option<DeviceCert>,
    /// Original wire frame 1 when it has been verified by this read.
    pub first: Option<Vec<u8>>,
    /// Physical base reported by the source after authorizing this read's anchor.
    pub base: Option<Cursor>,
    /// Verified frames after the `known` cursor.
    pub frames: Vec<Verified<Frame>>,
    /// Wire bytes of `frames` (`len || body || signature`), same order: kept to serve the log
    /// to peers (`docs/tech/sync.md` § P2P transport).
    pub raw: Vec<Vec<u8>>,
    /// Last complete frame; never behind `known`.
    pub cursor: Cursor,
    /// A trailing frame is still being written; read again later.
    pub incomplete_tail: bool,
}

/// Next frame for this device's log; returns bytes to append and the new cursor.
/// The first frame (`cursor == Cursor::START`) must carry the device certificate.
///
/// # Errors
/// [`Error::Format`] if the payload does not fit this log or exceeds 16 MiB.
pub fn append_frame(
    device_key: &SigningKey,
    cursor: &Cursor,
    vault_id: VaultId,
    device_id: DeviceId,
    payload: Payload,
) -> Result<(Vec<u8>, Cursor)> {
    let first = cursor.seq == 0;
    match &payload {
        Payload::DeviceCert(cert) if !first || cert.device_id != device_id => {
            return Err(format_error(
                "frame",
                "certificate only as frame 1 of its own device",
            ));
        }
        _ if first && !matches!(payload, Payload::DeviceCert(_)) => {
            return Err(format_error(
                "frame",
                "frame 1 must be the device certificate",
            ));
        }
        Payload::Record(r) if r.record.device != device_id || r.record.vault_id != vault_id => {
            return Err(format_error("frame", "record of another device or vault"));
        }
        _ => {}
    }
    let frame = Frame {
        vault_id,
        device_id,
        seq: cursor
            .seq
            .checked_add(1)
            .ok_or_else(|| format_error("log", "sequence overflow"))?,
        prev: cursor.hash,
        payload,
    };
    let (bytes, hash) = frame.seal(device_key)?;
    Ok((
        bytes,
        Cursor {
            seq: frame.seq,
            hash,
        },
    ))
}

/// Raw frame split from the byte stream.
pub(crate) struct RawFrame<'a> {
    pub(crate) body: &'a [u8],
    pub(crate) signature: &'a [u8; SIG_LEN],
}

/// Next complete frame at `rest`, `Ok(None)` if `rest` holds only part of one.
pub(crate) fn split_frame(rest: &[u8]) -> Result<Option<(RawFrame<'_>, usize)>> {
    let Some((len, after)) = rest.split_first_chunk::<4>() else {
        return Ok(None);
    };
    let len = usize::try_from(u32::from_le_bytes(*len))
        .map_err(|_| format_error("log", "frame too large"))?;
    if len > MAX_BODY {
        return Err(format_error("log", "frame exceeds 16 MiB"));
    }
    let Some((body, after)) = after.split_at_checked(len) else {
        return Ok(None);
    };
    let Some((signature, _)) = after.split_first_chunk::<SIG_LEN>() else {
        return Ok(None);
    };
    Ok(Some((RawFrame { body, signature }, 4 + len + SIG_LEN)))
}

/// Read state while walking a log.
pub(crate) struct Walk<'a> {
    pub(crate) auth: &'a dyn Authority,
    pub(crate) vault_id: VaultId,
    pub(crate) device_id: DeviceId,
    pub(crate) cert: Option<DeviceCert>,
    pub(crate) cursor: Cursor,
}

impl Walk<'_> {
    pub(crate) fn accept(&mut self, raw: &RawFrame<'_>) -> Result<Verified<Frame>> {
        let frame = Frame::decode_body(raw.body)?;
        if frame.vault_id != self.vault_id || frame.device_id != self.device_id {
            return Err(format_error("log", "frame of another vault or device"));
        }
        if Some(frame.seq) != self.cursor.seq.checked_add(1) || frame.prev != self.cursor.hash {
            return Err(format_error("log", "broken sequence or hash chain"));
        }
        match (&frame.payload, &self.cert) {
            (Payload::DeviceCert(cert), None) => {
                if cert.device_id != self.device_id {
                    return Err(Error::Signature);
                }
                self.auth.certify(cert)?;
                verify_body(&cert.device_key, raw.body, raw.signature)?;
                self.cert = Some(cert.clone());
            }
            (Payload::Record(signed), Some(cert)) => {
                verify_body(&cert.device_key, raw.body, raw.signature)?;
                let r = &signed.record;
                if r.device != self.device_id || r.vault_id != self.vault_id {
                    return Err(format_error("log", "record of another device or vault"));
                }
                signed.verify(&cert.device_key)?;
            }
            (Payload::Revocation(revocation), Some(cert)) => {
                verify_body(&cert.device_key, raw.body, raw.signature)?;
                self.auth.verify_revocation(revocation)?;
            }
            (Payload::Membership(_) | Payload::Checkpoint(_), Some(cert)) => {
                // Entries are checked when folded, snapshots before they are used.
                verify_body(&cert.device_key, raw.body, raw.signature)?;
            }
            (Payload::DeviceCert(_), Some(_)) => {
                return Err(format_error("log", "second certificate"));
            }
            (_, None) => {
                return Err(format_error("log", "frame 1 is not a certificate"));
            }
        }
        self.cursor = Cursor {
            seq: frame.seq,
            hash: body_hash(raw.body),
        };
        Ok(Verified::new(frame))
    }
}

/// Verify the log of `device_id` (taken from its file name) and return frames after `known`.
///
/// # Errors
/// [`Error::Format`] on malformed or inconsistent data, [`Error::Signature`] on a bad
/// certificate or frame signature, [`Error::Rollback`] if the log ends before `known`,
/// [`Error::Fork`] if the frame at `known.seq` differs.
pub fn read_log(
    bytes: &[u8],
    auth: &dyn Authority,
    vault_id: VaultId,
    device_id: DeviceId,
    known: Option<&Cursor>,
) -> Result<LogRead> {
    let walk = Walk {
        auth,
        vault_id,
        device_id,
        cert: None,
        cursor: Cursor::START,
    };
    if let Some(compacted) = compacted::parse(bytes)? {
        return compacted.read(walk, known.copied().unwrap_or(Cursor::START));
    }
    walk_log(walk, strip_header(bytes)?, known)
}

fn walk_log(mut walk: Walk<'_>, mut rest: &[u8], known: Option<&Cursor>) -> Result<LogRead> {
    let (mut frames, mut wire) = (Vec::new(), Vec::new());
    let mut first = None;
    let mut incomplete_tail = false;
    while !rest.is_empty() {
        let Some((raw, used)) = split_frame(rest)? else {
            incomplete_tail = true;
            break;
        };
        let frame = walk.accept(&raw)?;
        let (bytes, after) = rest.split_at(used);
        if frame.seq == 1 {
            first = Some(bytes.to_vec());
        }
        rest = after;
        match known {
            Some(k) if frame.seq == k.seq && walk.cursor.hash != k.hash => return Err(Error::Fork),
            Some(k) if frame.seq <= k.seq => {}
            _ => {
                frames.push(frame);
                wire.push(bytes.to_vec());
            }
        }
    }
    let mut cursor = walk.cursor;
    if let Some(k) = known.filter(|k| k.seq > cursor.seq) {
        if !incomplete_tail {
            return Err(Error::Rollback);
        }
        // Shorter only because a frame is mid-write: report nothing new, keep the known position.
        cursor = *k;
    }
    Ok(LogRead {
        cert: walk.cert,
        first,
        base: None,
        frames,
        raw: wire,
        cursor,
        incomplete_tail,
    })
}

/// Verify a folder log after an independently authenticated checkpoint cursor.
/// Only the frame boundaries, certificate and hash at the anchor are read from the prefix.
///
/// # Errors
/// An invalid certificate, anchor or tail, or a log ending before the anchor.
pub fn read_anchored_log(
    bytes: &[u8],
    auth: &dyn Authority,
    vault_id: VaultId,
    device_id: DeviceId,
    known: &Cursor,
) -> Result<LogRead> {
    if *known == Cursor::START {
        return read_log(bytes, auth, vault_id, device_id, None);
    }
    if bytes.starts_with(&compacted::HEADER) {
        return read_log(bytes, auth, vault_id, device_id, Some(known));
    }
    let mut rest = strip_header(bytes)?;
    let mut first = &[][..];
    for seq in 1..=known.seq {
        let (raw, used) = split_frame(rest)?.ok_or(Error::Rollback)?;
        let (frame, after) = rest.split_at(used);
        if seq == 1 {
            first = frame;
        }
        if seq == known.seq && body_hash(raw.body) != known.hash {
            return Err(Error::Fork);
        }
        rest = after;
    }
    let mut complete = rest;
    while let Some((_, used)) = split_frame(complete)? {
        complete = &complete[used..];
    }
    let tail = &rest[..rest.len() - complete.len()];
    let mut read = crate::continue_log(first, tail, auth, vault_id, device_id, known)?;
    read.incomplete_tail = !complete.is_empty();
    Ok(read)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use rs_pass_model::{Hlc, ItemId, Record, Timestamp};

    use super::*;
    use crate::cert::DeviceLabel;
    use crate::frame::SignedRecord;

    struct Fixture {
        user: SigningKey,
        device: SigningKey,
        vault: VaultId,
        id: DeviceId,
    }

    impl Fixture {
        fn new() -> Result<Self> {
            Ok(Self {
                user: SigningKey::generate()?,
                device: SigningKey::generate()?,
                vault: VaultId::new_random(),
                id: DeviceId::new_random(),
            })
        }

        fn record(&self, tag: u8) -> Record {
            Record {
                id: ItemId::new_random(),
                vault_id: self.vault,
                hlc: Hlc::new(u64::from(tag), 0),
                device: self.id,
                deleted: false,
                item_key: vec![tag],
                index: vec![tag; 3],
                secret: vec![tag; 5],
            }
        }

        fn signed(&self, tag: u8) -> Result<Payload> {
            Ok(Payload::Record(SignedRecord::sign(
                &self.device,
                self.record(tag),
            )?))
        }

        fn cert(&self) -> Result<Payload> {
            let cert = DeviceCert::issue(
                &self.user,
                self.id,
                &self.device.verifying_key(),
                Timestamp(1),
                DeviceLabel::this_platform(None),
            )?;
            Ok(Payload::DeviceCert(cert))
        }

        /// Log with certificate plus one record per tag; frame boundaries and cursors.
        fn log(&self, tags: &[u8]) -> Result<(Vec<u8>, Vec<usize>, Vec<Cursor>)> {
            let mut bytes = log_header().to_vec();
            let mut ends = Vec::new();
            let mut cursors = Vec::new();
            let mut cursor = Cursor::START;
            let payloads = std::iter::once(self.cert()).chain(tags.iter().map(|t| self.signed(*t)));
            for payload in payloads {
                let (frame, next) =
                    append_frame(&self.device, &cursor, self.vault, self.id, payload?)?;
                bytes.extend_from_slice(&frame);
                ends.push(bytes.len());
                cursors.push(next);
                cursor = next;
            }
            Ok((bytes, ends, cursors))
        }

        fn read(&self, bytes: &[u8], known: Option<&Cursor>) -> Result<LogRead> {
            read_log(
                bytes,
                &self.user.verifying_key(),
                self.vault,
                self.id,
                known,
            )
        }
    }

    fn records(read: &LogRead) -> Vec<u8> {
        read.frames
            .iter()
            .filter_map(|f| match &f.payload {
                Payload::Record(r) => r.record.item_key.first().copied(),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn appended_frames_read_back_verified() -> Result<()> {
        let fx = Fixture::new()?;
        let (bytes, _, cursors) = fx.log(&[1, 2, 3])?;
        let read = fx.read(&bytes, None)?;
        assert_eq!(read.frames.len(), 4);
        assert_eq!(records(&read), [1, 2, 3]);
        assert_eq!(Some(&read.cursor), cursors.last());
        assert!(read.cert.is_some() && !read.incomplete_tail);
        Ok(())
    }

    #[test]
    fn compacted_prefix_keeps_sequence_and_rejects_unknown_or_forked_anchors() -> Result<()> {
        let fx = Fixture::new()?;
        let (bytes, _, cursors) = fx.log(&[1, 2, 3])?;
        let cut = cursors[2];
        let head = cursors[3];
        let compacted = compact_log(&bytes, &fx.user.verifying_key(), fx.vault, fx.id, cut, head)?
            .ok_or(Error::Rollback)?;
        assert!(compacted.len() < bytes.len());
        assert!(matches!(fx.read(&compacted, None), Err(Error::Pruned(p)) if p == cut));
        let mut fork = cut;
        fork.hash[0] ^= 1;
        assert!(matches!(fx.read(&compacted, Some(&fork)), Err(Error::Fork)));
        let after = fx.read(&compacted, Some(&cut))?;
        let original = fx.read(&bytes, Some(&cut))?;
        assert_eq!(after.raw, original.raw);
        assert_eq!(after.cert, original.cert);
        assert_eq!(after.cursor, head);
        Ok(())
    }

    #[test]
    fn known_cursor_returns_only_new_frames() -> Result<()> {
        let fx = Fixture::new()?;
        let (bytes, _, cursors) = fx.log(&[1, 2, 3])?;
        let read = fx.read(&bytes, cursors.get(2))?;
        assert_eq!(records(&read), [3]);
        let again = fx.read(&bytes, Some(&read.cursor))?;
        assert_eq!(again.frames, []);
        Ok(())
    }

    #[test]
    fn truncated_log_is_rollback() -> Result<()> {
        let fx = Fixture::new()?;
        let (bytes, ends, cursors) = fx.log(&[1, 2, 3])?;
        let cut = bytes
            .get(..*ends.get(2).ok_or(Error::Fork)?)
            .ok_or(Error::Fork)?;
        assert!(matches!(fx.read(cut, cursors.get(3)), Err(Error::Rollback)));
        Ok(())
    }

    #[test]
    fn rewritten_history_is_fork() -> Result<()> {
        let fx = Fixture::new()?;
        let (_, _, cursors) = fx.log(&[1, 2])?;
        let (other, _, _) = fx.log(&[1, 9, 4])?;
        assert!(matches!(fx.read(&other, cursors.get(2)), Err(Error::Fork)));
        Ok(())
    }

    #[test]
    fn altered_body_is_rejected() -> Result<()> {
        let fx = Fixture::new()?;
        let (mut bytes, ends, _) = fx.log(&[1, 2])?;
        // Last byte of the secret ciphertext inside frame 3's body.
        let at = ends.get(2).ok_or(Error::Fork)? - SIG_LEN - 1;
        *bytes.get_mut(at).ok_or(Error::Fork)? ^= 1;
        assert!(fx.read(&bytes, None).is_err());
        Ok(())
    }

    #[test]
    fn partial_tail_is_reported_not_rejected() -> Result<()> {
        let fx = Fixture::new()?;
        let (bytes, ends, cursors) = fx.log(&[1, 2])?;
        let cut = bytes
            .get(..ends.get(2).ok_or(Error::Fork)? - 10)
            .ok_or(Error::Fork)?;
        let read = fx.read(cut, None)?;
        assert!(read.incomplete_tail);
        assert_eq!(records(&read), [1]);
        let behind = fx.read(cut, cursors.get(2))?;
        assert_eq!(behind.frames, []);
        assert_eq!(Some(&behind.cursor), cursors.get(2));
        Ok(())
    }

    #[test]
    fn cert_from_other_user_is_rejected() -> Result<()> {
        let fx = Fixture::new()?;
        let (bytes, _, _) = fx.log(&[1])?;
        let stranger = SigningKey::generate()?.verifying_key();
        assert!(matches!(
            read_log(&bytes, &stranger, fx.vault, fx.id, None),
            Err(Error::Signature)
        ));
        Ok(())
    }

    #[test]
    fn frame_signed_by_other_device_is_rejected() -> Result<()> {
        let fx = Fixture::new()?;
        let (mut bytes, _, cursors) = fx.log(&[1])?;
        let intruder = SigningKey::generate()?;
        let cursor = cursors.last().ok_or(Error::Fork)?;
        let (frame, _) = append_frame(&intruder, cursor, fx.vault, fx.id, fx.signed(2)?)?;
        bytes.extend_from_slice(&frame);
        assert!(matches!(fx.read(&bytes, None), Err(Error::Signature)));
        Ok(())
    }

    #[test]
    fn record_of_other_device_is_refused() -> Result<()> {
        let fx = Fixture::new()?;
        let (_, _, cursors) = fx.log(&[])?;
        let mut record = fx.record(1);
        record.device = DeviceId::new_random();
        let cursor = cursors.last().ok_or(Error::Fork)?;
        assert!(
            append_frame(
                &fx.device,
                cursor,
                fx.vault,
                fx.id,
                Payload::Record(SignedRecord::sign(&fx.device, record)?)
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn log_of_other_device_file_is_refused() -> Result<()> {
        let fx = Fixture::new()?;
        let (bytes, _, _) = fx.log(&[1])?;
        let wrong = read_log(
            &bytes,
            &fx.user.verifying_key(),
            fx.vault,
            DeviceId::new_random(),
            None,
        );
        assert!(wrong.is_err());
        Ok(())
    }

    #[test]
    fn garbage_is_format_error() -> Result<()> {
        let fx = Fixture::new()?;
        assert!(matches!(fx.read(b"nope", None), Err(Error::Format { .. })));
        let mut bytes = log_header().to_vec();
        bytes.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(fx.read(&bytes, None), Err(Error::Format { .. })));
        Ok(())
    }

    proptest! {
        #[test]
        fn any_record_sequence_round_trips(tags in proptest::collection::vec(any::<u8>(), 0..12)) {
            let fx = Fixture::new()?;
            let (bytes, _, cursors) = fx.log(&tags)?;
            let read = fx.read(&bytes, None)?;
            prop_assert_eq!(records(&read), tags);
            prop_assert_eq!(Some(&read.cursor), cursors.last());
        }
    }
}
