//! Named files in the encrypted item payload. Names are unique within an item.
use std::collections::BTreeMap;
use std::sync::Arc;

use minicbor::decode::{Decoder, Error as DecodeError};
use minicbor::encode::{Encoder, Error as EncodeError, Write};
use minicbor::{CborLen, Decode, Encode};

use crate::SecretBytes;

/// Combined file bytes per item, leaving room for its fields in one sync frame.
pub const MAX_ATTACHMENT_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_ATTACHMENTS: usize = 16;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AttachmentError {
    #[error("attachment name must be a single filename of at most 255 bytes")]
    Name,
    #[error("an attachment with this name already exists")]
    Duplicate,
    #[error("an item can hold at most 16 attachments totaling 8 MiB")]
    Limit,
    #[error("attachment does not exist")]
    Missing,
}

#[derive(Clone, Default)]
pub struct Attachments(Arc<BTreeMap<String, SecretBytes>>);

impl std::fmt::Debug for Attachments {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Attachments([REDACTED])")
    }
}

impl Attachments {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &SecretBytes)> {
        self.0.iter().map(|(name, data)| (name.as_str(), data))
    }

    #[must_use]
    pub fn get(&self, name: &str) -> Option<&SecretBytes> {
        self.0.get(name)
    }

    fn check_new(&self, name: &str, size: usize) -> Result<(), AttachmentError> {
        if name.trim().is_empty()
            || matches!(name, "." | "..")
            || name.len() > 255
            || name.contains(['/', '\\', ':'])
            || name.chars().any(char::is_control)
        {
            return Err(AttachmentError::Name);
        }
        if self.0.contains_key(name) {
            return Err(AttachmentError::Duplicate);
        }
        let used: usize = self.0.values().map(|b| b.expose().len()).sum();
        if self.0.len() >= MAX_ATTACHMENTS || size > MAX_ATTACHMENT_BYTES - used {
            return Err(AttachmentError::Limit);
        }
        Ok(())
    }

    /// # Errors
    /// Rejects invalid or duplicate names and files above the per-item limits.
    pub fn add(&mut self, name: String, bytes: SecretBytes) -> Result<(), AttachmentError> {
        self.check_new(&name, bytes.expose().len())?;
        Arc::make_mut(&mut self.0).insert(name, bytes);
        Ok(())
    }

    /// Copy a file from an import buffer after validating its name and size.
    ///
    /// # Errors
    /// As [`Self::add`].
    pub fn add_bytes(&mut self, name: &str, bytes: &[u8]) -> Result<(), AttachmentError> {
        self.check_new(name, bytes.len())?;
        Arc::make_mut(&mut self.0).insert(name.to_owned(), SecretBytes::from(bytes.to_vec()));
        Ok(())
    }

    /// # Errors
    /// Returns [`AttachmentError::Missing`] for an unknown filename.
    pub fn remove(&mut self, name: &str) -> Result<(), AttachmentError> {
        Arc::make_mut(&mut self.0)
            .remove(name)
            .map(drop)
            .ok_or(AttachmentError::Missing)
    }
}

impl<C> Encode<C> for Attachments {
    fn encode<W: Write>(
        &self,
        e: &mut Encoder<W>,
        ctx: &mut C,
    ) -> Result<(), EncodeError<W::Error>> {
        self.0.as_ref().encode(e, ctx)
    }
    fn is_nil(&self) -> bool {
        self.is_empty()
    }
}

impl<C> CborLen<C> for Attachments {
    fn cbor_len(&self, ctx: &mut C) -> usize {
        self.0.as_ref().cbor_len(ctx)
    }
}

impl<'b, C> Decode<'b, C> for Attachments {
    fn decode(d: &mut Decoder<'b>, _: &mut C) -> Result<Self, DecodeError> {
        let count = d
            .map()?
            .filter(|n| *n <= MAX_ATTACHMENTS as u64)
            .ok_or_else(|| DecodeError::message("invalid attachment count"))?;
        let mut files = Self::default();
        for _ in 0..count {
            let name = d.str()?;
            let bytes = d.bytes()?;
            files
                .add_bytes(name, bytes)
                .map_err(|_| DecodeError::message("invalid attachment"))?;
        }
        Ok(files)
    }
    fn nil() -> Option<Self> {
        Some(Self::default())
    }
}

/// Read a file selected for an item, including streams whose size is unknown.
/// The staging allocation is wiped even on a short read or a size-limit error.
///
/// # Errors
/// Fails on a read error or if the file exceeds the per-item size limit.
pub fn read_attachment(reader: impl std::io::Read) -> std::io::Result<SecretBytes> {
    use std::io::Read as _;
    let capacity = MAX_ATTACHMENT_BYTES + 1;
    let mut buf = zeroize::Zeroizing::new(Vec::with_capacity(capacity + 32));
    reader.take(capacity as u64).read_to_end(&mut buf)?;
    if buf.len() > MAX_ATTACHMENT_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            AttachmentError::Limit,
        ));
    }
    Ok(SecretBytes::from(buf.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_and_duplicate_names_apply_to_add_and_decode() -> Result<(), Box<dyn std::error::Error>>
    {
        let mut files = Attachments::default();
        let name = "scan.pdf";
        files.add(name.into(), vec![0; MAX_ATTACHMENT_BYTES].into())?;
        assert_eq!(
            files.add(name.into(), Vec::new().into()),
            Err(AttachmentError::Duplicate)
        );
        assert_eq!(
            files.add("other".into(), vec![1].into()),
            Err(AttachmentError::Limit)
        );
        assert_eq!(
            files.add("../file".into(), Vec::new().into()),
            Err(AttachmentError::Name)
        );
        files.remove(name)?;
        for n in 0..MAX_ATTACHMENTS {
            files.add(n.to_string(), Vec::new().into())?;
        }
        assert_eq!(
            files.add("overflow".into(), Vec::new().into()),
            Err(AttachmentError::Limit)
        );
        let mut raw = minicbor::Encoder::new(Vec::new());
        raw.map(2)?.str(name)?.bytes(b"a")?.str(name)?.bytes(b"b")?;
        assert!(minicbor::decode::<Attachments>(&raw.into_writer()).is_err());
        Ok(())
    }
}
