//! Secret-tier framing for items with files. Each chunk belongs to one item revision.
use rs_pass_crypto::{Aad, ItemKey, Revision, SEAL_OVERHEAD, open, seal};
use rs_pass_model::{ItemId, VaultId};
use secrecy::ExposeSecret;
use zeroize::Zeroizing;

use crate::{Error, Result};

pub(crate) const VERSION: u8 = 2;
const CHUNK: usize = 128 * 1024;
// Includes the item fields and field clocks. The signed frame must fit in 16 MiB.
const MAX_PLAIN: usize = 12 * 1024 * 1024;

#[derive(Debug)]
pub struct RecordChunks<'a> {
    pub vault: VaultId,
    pub item: ItemId,
    pub revision: &'a Revision,
}

impl RecordChunks<'_> {
    fn aad(&self, index: u32, total: u32) -> Aad {
        Aad::item_chunk(
            self.vault.as_bytes(),
            self.item.as_bytes(),
            self.revision,
            index,
            total,
        )
    }

    /// Seal the secret state of an item carrying attachments.
    ///
    /// # Errors
    /// Invalid payload size or encryption failure.
    pub fn seal(&self, key: &ItemKey, plain: &[u8]) -> Result<Vec<u8>> {
        if plain.is_empty() || plain.len() > MAX_PLAIN {
            return Err(bad_size());
        }
        let total = u32::try_from(plain.len()).map_err(|_| bad_size())?;
        let mut out =
            Vec::with_capacity(5 + plain.len() + plain.len().div_ceil(CHUNK) * SEAL_OVERHEAD);
        out.push(VERSION);
        out.extend_from_slice(&total.to_be_bytes());
        for (index, chunk) in (0u32..).zip(plain.chunks(CHUNK)) {
            let sealed = seal(key, chunk, &self.aad(index, total))?;
            out.extend_from_slice(&sealed);
        }
        Ok(out)
    }

    pub(super) fn open(&self, key: &ItemKey, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let bad = || Error::Signature;
        let mut bytes = blob.strip_prefix(&[VERSION]).ok_or_else(bad)?;
        let total = u32_be(&mut bytes).ok_or_else(bad)?;
        let size = total as usize;
        if size == 0
            || size > MAX_PLAIN
            || bytes.len() != size + size.div_ceil(CHUNK) * SEAL_OVERHEAD
        {
            return Err(bad());
        }
        let mut out = Zeroizing::new(Vec::with_capacity(size));
        for (index, offset) in (0u32..).zip((0..size).step_by(CHUNK)) {
            let len = CHUNK.min(size - offset) + SEAL_OVERHEAD;
            let (sealed, tail) = bytes.split_at_checked(len).ok_or_else(bad)?;
            let chunk = open(key, sealed, &self.aad(index, total)).map_err(|_| bad())?;
            if chunk.expose_secret().len() != CHUNK.min(size - offset) {
                return Err(bad());
            }
            out.extend_from_slice(chunk.expose_secret());
            bytes = tail;
        }
        if !bytes.is_empty() {
            return Err(bad());
        }
        Ok(out)
    }
}

fn bad_size() -> Error {
    crate::format_error("record chunks", "payload exceeds size limit or is empty")
}

fn u32_be(bytes: &mut &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(bytes.split_off(..4)?.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use rs_pass_crypto::SymmetricKey as _;

    use super::*;

    #[test]
    fn chunk_order_length_and_revision_are_authenticated() -> Result<()> {
        let revision = Revision {
            wall_ms: 1,
            counter: 0,
            device: [3; 16],
        };
        let ctx = RecordChunks {
            vault: VaultId::new_random(),
            item: ItemId::new_random(),
            revision: &revision,
        };
        let key = ItemKey::generate()?;
        let plain = vec![0xa5; 2 * CHUNK + 7];
        let sealed = ctx.seal(&key, &plain)?;
        assert_eq!(*ctx.open(&key, &sealed)?, plain);
        let revised = Revision {
            counter: 1,
            ..revision
        };
        assert!(
            RecordChunks {
                revision: &revised,
                ..ctx
            }
            .open(&key, &sealed)
            .is_err()
        );
        let mut changed = sealed.clone();
        let chunks = changed.get_mut(5..).ok_or(Error::Signature)?;
        let (a, rest) = chunks.split_at_mut(CHUNK + SEAL_OVERHEAD);
        a.swap_with_slice(rest.get_mut(..a.len()).ok_or(Error::Signature)?);
        assert!(ctx.open(&key, &changed).is_err());
        let mut truncated = sealed;
        truncated.pop();
        assert!(ctx.open(&key, &truncated).is_err());
        Ok(())
    }
}
