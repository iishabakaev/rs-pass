//! Length-prefixed JSON frames. Native messaging uses native byte order, the local socket
//! little-endian; both are little-endian on every supported target, so one codec serves both.

use std::io::{ErrorKind, Read, Write};

use crate::{Error, Result};

/// Largest frame body in either direction (1 MiB).
pub const MAX_FRAME: usize = 1 << 20;

/// Reads one native messaging frame (browser → host). `None` on clean EOF.
///
/// # Errors
/// I/O failure, EOF inside a frame, or a body over [`MAX_FRAME`].
pub fn read_native(r: &mut impl Read) -> Result<Option<Vec<u8>>> {
    read_with(r, u32::from_ne_bytes)
}

/// Writes one native messaging frame (host → browser).
///
/// # Errors
/// I/O failure or a body over [`MAX_FRAME`].
pub fn write_native(w: &mut impl Write, json: &[u8]) -> Result<()> {
    write_with(w, json, u32::to_ne_bytes)
}

/// Reads one local socket frame. `None` on clean EOF.
///
/// # Errors
/// I/O failure, EOF inside a frame, or a body over [`MAX_FRAME`].
pub fn read_frame(r: &mut impl Read) -> Result<Option<Vec<u8>>> {
    read_with(r, u32::from_le_bytes)
}

/// Writes one local socket frame.
///
/// # Errors
/// I/O failure or a body over [`MAX_FRAME`].
pub fn write_frame(w: &mut impl Write, json: &[u8]) -> Result<()> {
    write_with(w, json, u32::to_le_bytes)
}

fn read_with(r: &mut impl Read, decode: fn([u8; 4]) -> u32) -> Result<Option<Vec<u8>>> {
    let mut prefix = [0u8; 4];
    let mut filled = 0;
    while filled < prefix.len() {
        match r.read(&mut prefix[filled..]) {
            Ok(0) if filled == 0 => return Ok(None),
            Ok(0) => return Err(Error::Truncated),
            Ok(n) => filled += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    let len = usize::try_from(decode(prefix)).map_err(|_| Error::FrameTooLarge(usize::MAX))?;
    if len > MAX_FRAME {
        return Err(Error::FrameTooLarge(len));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).map_err(|e| match e.kind() {
        ErrorKind::UnexpectedEof => Error::Truncated,
        _ => e.into(),
    })?;
    Ok(Some(body))
}

fn write_with(w: &mut impl Write, json: &[u8], encode: fn(u32) -> [u8; 4]) -> Result<()> {
    if json.len() > MAX_FRAME {
        return Err(Error::FrameTooLarge(json.len()));
    }
    let len = u32::try_from(json.len()).map_err(|_| Error::FrameTooLarge(json.len()))?;
    let mut buf = Vec::with_capacity(4 + json.len());
    buf.extend_from_slice(&encode(len));
    buf.extend_from_slice(json);
    w.write_all(&buf)?;
    w.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use proptest::prelude::*;

    use super::*;

    #[test]
    fn socket_frame_is_little_endian_length_then_body() -> Result<()> {
        let mut out = Vec::new();
        write_frame(&mut out, b"{}")?;
        assert_eq!(out, [2, 0, 0, 0, b'{', b'}']);
        Ok(())
    }

    #[test]
    fn frames_round_trip_in_sequence() -> Result<()> {
        let mut out = Vec::new();
        write_native(&mut out, br#"{"id":1}"#)?;
        write_native(&mut out, b"")?;
        let mut r = Cursor::new(out);
        assert_eq!(read_native(&mut r)?.as_deref(), Some(&br#"{"id":1}"#[..]));
        assert_eq!(read_native(&mut r)?.as_deref(), Some(&b""[..]));
        assert_eq!(read_native(&mut r)?, None);
        Ok(())
    }

    #[test]
    fn partial_prefix_is_truncated() {
        let err = read_frame(&mut Cursor::new(vec![5, 0])).unwrap_err();
        assert!(matches!(err, Error::Truncated));
    }

    #[test]
    fn partial_body_is_truncated() {
        let err = read_frame(&mut Cursor::new(vec![5, 0, 0, 0, b'a'])).unwrap_err();
        assert!(matches!(err, Error::Truncated));
    }

    #[test]
    fn oversize_prefix_is_rejected_before_reading_body() {
        let len = u32::try_from(MAX_FRAME + 1)
            .unwrap_or(u32::MAX)
            .to_le_bytes();
        let err = read_frame(&mut Cursor::new(len.to_vec())).unwrap_err();
        assert!(matches!(err, Error::FrameTooLarge(n) if n == MAX_FRAME + 1));
    }

    #[test]
    fn oversize_write_is_rejected_and_writes_nothing() {
        let mut out = Vec::new();
        let err = write_native(&mut out, &vec![b' '; MAX_FRAME + 1]).unwrap_err();
        assert!(matches!(err, Error::FrameTooLarge(_)));
        assert_eq!(out, b"");
    }

    #[test]
    fn max_size_frame_is_accepted() -> Result<()> {
        let body = vec![b'x'; MAX_FRAME];
        let mut out = Vec::new();
        write_frame(&mut out, &body)?;
        assert_eq!(read_frame(&mut Cursor::new(out))?, Some(body));
        Ok(())
    }

    proptest! {
        #[test]
        fn any_body_round_trips(bodies in proptest::collection::vec(
            proptest::collection::vec(any::<u8>(), 0..512), 0..8)) {
            let mut out = Vec::new();
            for b in &bodies {
                write_frame(&mut out, b)?;
            }
            let mut r = Cursor::new(out);
            for b in &bodies {
                prop_assert_eq!(read_frame(&mut r)?, Some(b.clone()));
            }
            prop_assert_eq!(read_frame(&mut r)?, None);
        }
    }
}
