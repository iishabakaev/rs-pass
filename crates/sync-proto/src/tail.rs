//! Log continuation for transports that serve frames after a cursor instead of whole logs
//! (`docs/tech/sync.md` § Server transport). Raw frames, no `RSPL` header.

use rs_pass_model::{DeviceId, VaultId};

use crate::frame::body_hash;
use crate::log::{RawFrame, Walk, split_frame};
use crate::membership::Authority;
use crate::{Cursor, Error, Frame, LogRead, Result, format_error};

/// Complete raw frames in `bytes`, in order. An incomplete trailing frame is an error.
///
/// # Errors
/// [`Error::Format`] on a malformed or truncated frame.
pub fn split_frames(bytes: &[u8]) -> Result<Vec<&[u8]>> {
    let mut out = Vec::new();
    let mut rest = bytes;
    while !rest.is_empty() {
        let (_, used) = next(rest)?;
        let (frame, after) = rest.split_at(used);
        out.push(frame);
        rest = after;
    }
    Ok(out)
}

/// Frames in `bytes` (complete raw frames), decoded without checking signatures, chain or
/// authority: only for frames verified when they were stored (the server's audit).
///
/// # Errors
/// [`Error::Format`] on a malformed or truncated frame.
pub fn decode_frames(bytes: &[u8]) -> Result<Vec<Frame>> {
    let mut out = Vec::new();
    let mut rest = bytes;
    while !rest.is_empty() {
        let (raw, used) = next(rest)?;
        out.push(Frame::decode_body(raw.body)?);
        rest = rest.get(used..).unwrap_or_default();
    }
    Ok(out)
}

/// Cursor after the raw frame `frame` with sequence number `seq`.
///
/// # Errors
/// [`Error::Format`] if `frame` is not exactly one complete frame.
pub fn frame_cursor(frame: &[u8], seq: u64) -> Result<Cursor> {
    let (raw, used) = next(frame)?;
    if used != frame.len() {
        return Err(format_error("frame", "trailing bytes"));
    }
    Ok(Cursor {
        seq,
        hash: body_hash(raw.body),
    })
}

fn next(rest: &[u8]) -> Result<(RawFrame<'_>, usize)> {
    split_frame(rest)?.ok_or_else(|| format_error("log", "truncated frame"))
}

/// Verify `tail` (raw frames) continuing `device_id`'s log after `known`. `first` is the
/// log's frame 1 (device certificate) when `known.seq > 0`; ignored at the log start.
/// Returns the certificate, the verified frames of `tail` and the cursor after them.
///
/// # Errors
/// [`Error::Format`] on malformed, truncated or out-of-sequence frames (a `tail` that does
/// not chain from `known` is [`Error::Fork`]), [`Error::Signature`] on a bad certificate or
/// frame signature.
pub fn continue_log(
    first: &[u8],
    tail: &[u8],
    auth: &dyn Authority,
    vault_id: VaultId,
    device_id: DeviceId,
    known: &Cursor,
) -> Result<LogRead> {
    let mut walk = Walk {
        auth,
        vault_id,
        device_id,
        cert: None,
        cursor: Cursor::START,
    };
    if known.seq > 0 {
        let (raw, used) = next(first)?;
        if used != first.len() {
            return Err(format_error("log", "frame 1 has trailing bytes"));
        }
        walk.accept(&raw)?;
        if known.seq == 1 && walk.cursor != *known {
            return Err(Error::Fork);
        }
        walk.cursor = *known;
    }
    let (mut frames, mut wire) = (Vec::new(), Vec::new());
    let mut rest = tail;
    while !rest.is_empty() {
        let (raw, used) = next(rest)?;
        wire.push(rest.get(..used).unwrap_or_default().to_vec());
        let expected = walk.cursor;
        let frame = walk
            .accept(&raw)
            .map_err(|e| match seq_and_prev(raw.body) {
                Some((seq, prev)) if seq == expected.seq + 1 && prev != expected.hash => {
                    Error::Fork
                }
                _ => e,
            })?;
        frames.push(frame);
        rest = rest.get(used..).unwrap_or_default();
    }
    Ok(LogRead {
        cert: walk.cert,
        base: None,
        first: if known.seq > 0 {
            Some(first.to_vec())
        } else {
            wire.first().cloned()
        },
        frames,
        raw: wire,
        cursor: walk.cursor,
        incomplete_tail: false,
    })
}

/// `(seq, prev)` of a frame body, to tell a fork (right seq, other history) from garbage.
fn seq_and_prev(body: &[u8]) -> Option<(u64, [u8; 32])> {
    crate::Frame::decode_body(body)
        .ok()
        .map(|f| (f.seq, f.prev))
}

#[cfg(test)]
mod tests {
    use rs_pass_crypto::SigningKey;
    use rs_pass_model::{Hlc, ItemId, Record, Timestamp};

    use super::*;
    use crate::{DeviceCert, DeviceLabel, Payload, SignedRecord, append_frame};

    struct Log {
        user: SigningKey,
        vault: VaultId,
        device: DeviceId,
        frames: Vec<Vec<u8>>,
        cursors: Vec<Cursor>,
    }

    fn log(tags: &[u8]) -> Result<Log> {
        let user = SigningKey::generate()?;
        let key = SigningKey::generate()?;
        let (vault, device) = (VaultId::new_random(), DeviceId::new_random());
        let cert = DeviceCert::issue(
            &user,
            device,
            &key.verifying_key(),
            Timestamp(1),
            DeviceLabel::this_platform(None),
        )?;
        let mut payloads = vec![Payload::DeviceCert(cert)];
        for tag in tags {
            let record = Record {
                id: ItemId::new_random(),
                vault_id: vault,
                hlc: Hlc::new(u64::from(*tag), 0),
                device,
                deleted: false,
                item_key: vec![*tag],
                index: vec![*tag],
                secret: vec![*tag],
            };
            payloads.push(Payload::Record(SignedRecord::sign(&key, record)?));
        }
        let (mut frames, mut cursors, mut cursor) = (Vec::new(), Vec::new(), Cursor::START);
        for payload in payloads {
            let (bytes, next) = append_frame(&key, &cursor, vault, device, payload)?;
            frames.push(bytes);
            cursors.push(next);
            cursor = next;
        }
        Ok(Log {
            user,
            vault,
            device,
            frames,
            cursors,
        })
    }

    impl Log {
        fn read(&self, from: usize, known: &Cursor) -> Result<LogRead> {
            let first = self.frames.first().cloned().unwrap_or_default();
            let tail = self.frames.get(from..).unwrap_or_default().concat();
            continue_log(
                &first,
                &tail,
                &self.user.verifying_key(),
                self.vault,
                self.device,
                known,
            )
        }

        fn cursor(&self, i: usize) -> Result<Cursor> {
            self.cursors.get(i).copied().ok_or(Error::Fork)
        }
    }

    #[test]
    fn continues_from_cursor_with_certificate() -> Result<()> {
        let log = log(&[1, 2, 3])?;
        let read = log.read(2, &log.cursor(1)?)?;
        assert!(read.cert.is_some());
        assert_eq!(read.frames.len(), 2);
        assert_eq!(read.cursor, log.cursor(3)?);
        let whole = log.read(0, &Cursor::START)?;
        assert_eq!(whole.frames.len(), 4);
        Ok(())
    }

    #[test]
    fn other_history_is_fork() -> Result<()> {
        let log = log(&[1, 2])?;
        let elsewhere = Cursor {
            seq: 2,
            hash: [5; 32],
        };
        assert!(matches!(log.read(2, &elsewhere), Err(Error::Fork)));
        let at_cert = Cursor {
            seq: 1,
            hash: [5; 32],
        };
        assert!(matches!(log.read(1, &at_cert), Err(Error::Fork)));
        Ok(())
    }

    #[test]
    fn gap_and_truncation_are_rejected() -> Result<()> {
        let log = log(&[1, 2, 3])?;
        assert!(log.read(3, &log.cursor(1)?).is_err());
        let first = log.frames.first().cloned().unwrap_or_default();
        let mut tail = log.frames.get(2..).unwrap_or_default().concat();
        tail.truncate(tail.len() - 1);
        let user = log.user.verifying_key();
        let cut = continue_log(&first, &tail, &user, log.vault, log.device, &log.cursor(1)?);
        assert!(matches!(cut, Err(Error::Format { .. })));
        Ok(())
    }

    #[test]
    fn split_and_cursor_match_append() -> Result<()> {
        let log = log(&[1, 2])?;
        let all = log.frames.concat();
        let parts = split_frames(&all)?;
        assert_eq!(parts.len(), 3);
        for (i, part) in parts.iter().enumerate() {
            assert_eq!(frame_cursor(part, i as u64 + 1)?, log.cursor(i)?);
        }
        assert!(split_frames(&all[..all.len() - 1]).is_err());
        Ok(())
    }

    #[test]
    fn decode_frames_without_authority() -> Result<()> {
        let log = log(&[1, 2])?;
        let frames = decode_frames(&log.frames[1..].concat())?;
        let seqs: Vec<u64> = frames.iter().map(|f| f.seq).collect();
        assert_eq!(seqs, [2, 3]);
        assert!(matches!(frames[0].payload, Payload::Record(_)));
        let all = log.frames.concat();
        assert!(decode_frames(&all[..all.len() - 1]).is_err());
        Ok(())
    }
}
