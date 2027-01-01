//! A request can end only at a signed frame boundary. The local watermark still
//! describes the whole append, including control frames preceding the records.

use rs_pass_sync_client::{Error, Result, Transport};
use rs_pass_sync_proto::{Cursor, Error as ProtocolError, frame_cursor};

use super::{Outgoing, Place, SyncRound};

// Two CBOR maps, four small keys, a u64, the 32-byte hash and the byte-string lengths.
const FRAME_BUDGET: usize = 32 * 1024 * 1024 - 64;

impl SyncRound {
    pub(super) fn push_own(&self, transport: &dyn Transport, out: &Outgoing) -> Result<()> {
        let auth = self.auth.as_dyn();
        if matches!(self.target.place, Place::Folder(_)) {
            return transport.push(self.device, auth, &out.start, &out.frames);
        }
        let mut cursor = out.start;
        let mut rest = out.frames.as_slice();
        let mut cap = usize::MAX;
        while !rest.is_empty() {
            let count = batch_len(rest, cap);
            let batch = &rest[..count];
            // ServerTransport validates the acknowledged sequence and hash on each push.
            match transport.push(self.device, auth, &cursor, batch) {
                Ok(()) => {
                    cursor = end_cursor(cursor, batch)?;
                    rest = &rest[count..];
                }
                Err(Error::Server {
                    status: 413, code, ..
                }) => {
                    if count == 1 {
                        return Err(Error::Server {
                            op: "push single log frame",
                            status: 413,
                            code,
                        });
                    }
                    cap = count / 2;
                }
                Err(error @ Error::Diverged { on_disk, .. }) if on_disk > cursor.seq => {
                    // A previous attempt may have committed only the first few batches.
                    // Otherwise let ordinary own-log recovery reconcile the different chain.
                    let read = match transport.read(self.device, auth, Some(&cursor)) {
                        Err(Error::Proto(ProtocolError::Pruned(_))) => return Err(error),
                        other => other?,
                    };
                    if read.cert.as_ref() != Some(&self.cert)
                        || read.incomplete_tail
                        || read.raw.is_empty()
                        || !rest.starts_with(&read.raw)
                    {
                        return Err(error);
                    }
                    cursor = read.cursor;
                    rest = &rest[read.raw.len()..];
                }
                Err(error) => return Err(error),
            }
        }
        if cursor != out.end {
            return Err(ProtocolError::Fork.into());
        }
        Ok(())
    }
}

fn batch_len(frames: &[Vec<u8>], cap: usize) -> usize {
    let mut bytes = 0usize;
    frames
        .iter()
        .take(cap)
        .take_while(|frame| {
            bytes = bytes.saturating_add(frame.len());
            bytes <= FRAME_BUDGET
        })
        .count()
        .max(1)
}

fn end_cursor(start: Cursor, frames: &[Vec<u8>]) -> Result<Cursor> {
    let seq = u64::try_from(frames.len())
        .ok()
        .and_then(|n| start.seq.checked_add(n))
        .ok_or(ProtocolError::Fork)?;
    Ok(frame_cursor(
        frames.last().ok_or(ProtocolError::Fork)?,
        seq,
    )?)
}
