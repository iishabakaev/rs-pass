use crate::{Error, Result};

/// Uniform index in `0..len` by rejection sampling (no modulo bias).
pub(crate) fn index(len: usize) -> Result<usize> {
    let len = u32::try_from(len).map_err(|_| Error::Rules("set too large"))?;
    if len == 0 {
        return Err(Error::Rules("empty set"));
    }
    let zone = u32::MAX - (u32::MAX % len);
    loop {
        let mut buf = [0u8; 4];
        getrandom::fill(&mut buf).map_err(|_| Error::Rng)?;
        let n = u32::from_le_bytes(buf);
        if n < zone {
            return usize::try_from(n % len).map_err(|_| Error::Rules("set too large"));
        }
    }
}
