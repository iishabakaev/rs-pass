//! Folder storage envelope for the unchanged signed suffix of a device log.

use rs_pass_model::{DeviceId, VaultId};

use super::{Cursor, LogRead, Walk, split_frame, strip_header, walk_log};
use crate::{Authority, Error, Result, format_error, frame_cursor, read_log};

pub(super) const HEADER: [u8; 5] = *b"RSPL\x02";

#[derive(Debug)]
pub(super) struct Compacted<'a> {
    base: Cursor,
    first: &'a [u8],
    tail: &'a [u8],
}

pub(super) fn parse(bytes: &[u8]) -> Result<Option<Compacted<'_>>> {
    let Some(rest) = bytes.strip_prefix(&HEADER) else {
        return Ok(None);
    };
    let malformed = || format_error("log", "invalid compacted header");
    let (seq, rest) = rest.split_first_chunk::<8>().ok_or_else(malformed)?;
    let (hash, body) = rest.split_first_chunk::<32>().ok_or_else(malformed)?;
    let seq = u64::from_le_bytes(*seq);
    if seq < 2 {
        return Err(malformed());
    }
    let (_, used) = split_frame(body)?.ok_or_else(malformed)?;
    let (first, tail) = body.split_at(used);
    Ok(Some(Compacted {
        base: Cursor { seq, hash: *hash },
        first,
        tail,
    }))
}

impl Compacted<'_> {
    pub(super) fn read(self, mut walk: Walk<'_>, known: Cursor) -> Result<LogRead> {
        if known.seq < self.base.seq {
            return Err(Error::Pruned(self.base));
        }
        if known.seq == self.base.seq && known != self.base {
            return Err(Error::Fork);
        }
        let (first, _) = split_frame(self.first)?
            .ok_or_else(|| format_error("log", "missing original certificate"))?;
        walk.accept(&first)?;
        walk.cursor = self.base;
        let mut read = walk_log(walk, self.tail, Some(&known))?;
        read.first = Some(self.first.to_vec());
        read.base = Some(self.base);
        Ok(read)
    }
}

/// File offset after the last complete frame, including a compacted header if present.
///
/// # Errors
/// Invalid file header or frame lengths.
pub fn complete_log_len(bytes: &[u8]) -> Result<usize> {
    let mut rest = match parse(bytes)? {
        Some(compacted) => compacted.tail,
        None => strip_header(bytes)?,
    };
    while let Some((_, used)) = split_frame(rest)? {
        rest = &rest[used..];
    }
    Ok(bytes.len() - rest.len())
}

/// Encode an unchanged signed suffix. The caller has authorized `cut` and holds the
/// publication lock. `expected` pins the head to the chain already committed by the caller.
///
/// # Errors
/// Invalid certificate, changed chain, incomplete input or unknown cut.
pub fn compact_log(
    bytes: &[u8],
    auth: &dyn Authority,
    vault: VaultId,
    device: DeviceId,
    cut: Cursor,
    expected: Cursor,
) -> Result<Option<Vec<u8>>> {
    let (base, first, tail) = if let Some(c) = parse(bytes)? {
        (c.base, c.first, c.tail)
    } else {
        let log = strip_header(bytes)?;
        let (_, length) = split_frame(log)?.ok_or(Error::Rollback)?;
        let (first, tail) = log.split_at(length);
        (frame_cursor(first, 1)?, first, tail)
    };
    if cut.seq <= base.seq {
        if cut.seq == base.seq && cut != base {
            return Err(Error::Fork);
        }
        return Ok(None);
    }
    let check = read_log(bytes, auth, vault, device, Some(&expected))?;
    if check.incomplete_tail || check.cursor != expected || cut.seq > expected.seq {
        return Err(Error::Rollback);
    }
    let mut remaining = tail;
    for seq in (base.seq + 1)..=cut.seq {
        let (_, length) = split_frame(remaining)?.ok_or(Error::Rollback)?;
        let (frame, after) = remaining.split_at(length);
        if seq == cut.seq && frame_cursor(frame, seq)? != cut {
            return Err(Error::Fork);
        }
        remaining = after;
    }
    let output = [
        HEADER.as_slice(),
        &cut.seq.to_le_bytes(),
        &cut.hash,
        first,
        remaining,
    ]
    .concat();
    Ok((output.len() < bytes.len()).then_some(output))
}

/// Construct an empty retained suffix around a verified checkpoint cut.
///
/// # Errors
/// Invalid first frame or cut.
pub fn seed_log(
    first: &[u8],
    auth: &dyn Authority,
    vault: VaultId,
    device: DeviceId,
    cut: Cursor,
) -> Result<Vec<u8>> {
    let read = crate::continue_log(&[], first, auth, vault, device, &Cursor::START)?;
    if read.cursor.seq != 1 || read.cert.is_none() || cut.seq < 2 {
        return Err(Error::Signature);
    }
    Ok([HEADER.as_slice(), &cut.seq.to_le_bytes(), &cut.hash, first].concat())
}
