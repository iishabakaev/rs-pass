use core::{fmt, ops::Deref};

use minicbor::{Decode, Decoder, Encoder, bytes::ByteSlice};
use rs_pass_crypto::{
    Purpose,
    signature_v2::{Signature, SigningKey},
};
use rs_pass_model::{Hlc, Record};

use super::{CertifiedDevice, Scope, WireScope, wire};
use crate::{Error, Result, decode_error, format_error, frame::MAX_BODY};

const WHAT: &str = "v2 revision";
/// Maximum canonical record length in bytes, excluding the signed envelope.
pub const MAX_RECORD: usize = 15 * 1024 * 1024;

fn validate(scope: &Scope, epoch: u32, record: &Record) -> Result<()> {
    if scope.vault_id() != record.vault_id || epoch == 0 {
        return Err(Error::Signature);
    }
    if i64::try_from(record.hlc.wall_ms()).is_err() || minicbor::len(record) > MAX_RECORD {
        return Err(format_error(WHAT, "record exceeds storage limits"));
    }
    if [&record.item_key, &record.index, &record.secret]
        .iter()
        .any(|field| field.is_empty() != record.deleted)
    {
        return Err(format_error(WHAT, "invalid ciphertexts for deletion flag"));
    }
    Ok(())
}

fn body(scope: &Scope, epoch: u32, record: &Record) -> Result<Vec<u8>> {
    // Encode Record directly inside the bstr, without a second 15 MiB buffer.
    let len = minicbor::len(record);
    let capacity = 1 + minicbor::len(scope) + minicbor::len(epoch) + minicbor::len(len) + len;
    let mut e = Encoder::new(Vec::with_capacity(capacity));
    e.array(3)
        .and_then(|e| e.encode(scope))
        .and_then(|e| e.u32(epoch))
        .and_then(|e| e.bytes_len(len as u64))
        .and_then(|e| e.encode(record))
        .map_err(|_| format_error(WHAT, "cannot encode"))?;
    Ok(e.into_writer())
}

fn field<'a, T: Decode<'a, ()>>(d: &mut Decoder<'a>, expected: u8) -> Result<T> {
    if d.u8().map_err(|e| decode_error(WHAT, &e))? != expected {
        return Err(format_error(WHAT, "unexpected record field"));
    }
    d.decode().map_err(|e| decode_error(WHAT, &e))
}

// The general model reader skips unknown map entries. Require the exact signed
// schema here, including the two-element HLC, before copying ciphertexts.
fn decode_record(input: &[u8]) -> Result<Record> {
    let mut d = Decoder::new(input);
    if input.len() > MAX_RECORD || d.map().map_err(|e| decode_error(WHAT, &e))? != Some(8) {
        return Err(format_error(WHAT, "invalid record length"));
    }
    let id = field(&mut d, 0)?;
    let vault_id = field(&mut d, 1)?;
    let (wall, counter) = field(&mut d, 2)?;
    let device = field(&mut d, 3)?;
    let deleted = field(&mut d, 4)?;
    let item_key: &ByteSlice = field(&mut d, 5)?;
    let index: &ByteSlice = field(&mut d, 6)?;
    let secret: &ByteSlice = field(&mut d, 7)?;
    if d.position() != input.len() {
        return Err(format_error(WHAT, "trailing record bytes"));
    }
    let record = Record {
        id,
        vault_id,
        hlc: Hlc::new(wall, counter),
        device,
        deleted,
        item_key: item_key.to_vec(),
        index: index.to_vec(),
        secret: secret.to_vec(),
    };
    wire::canonical(WHAT, input, &record)?;
    Ok(record)
}

/// One signature covers the same revision in storage and in a log.
#[derive(Clone, PartialEq, Eq)]
pub struct SignedRevision {
    scope: Scope,
    epoch: u32,
    record: Record,
    signature: Signature,
}

impl fmt::Debug for SignedRevision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedRevision")
            .field("id", &self.record.id)
            .field("device", &self.record.device)
            .finish_non_exhaustive()
    }
}

impl SignedRevision {
    /// Sign a fresh revision. Restore existing rows with [`Self::from_parts`].
    ///
    /// # Errors
    /// Wrong device, vault or scope, invalid record or epoch, or signing failure.
    pub fn sign(
        scope: &Scope,
        epoch: u32,
        certified: &CertifiedDevice,
        signer: &SigningKey,
        record: Record,
    ) -> Result<Self> {
        certified.check_key(scope, signer)?;
        if record.device != certified.device_id() {
            return Err(Error::Signature);
        }
        validate(scope, epoch, &record)?;
        let signature = wire::sign(
            signer,
            certified.signer(),
            Purpose::Record,
            &body(scope, epoch, &record)?,
        )?;
        Ok(Self {
            scope: *scope,
            epoch,
            record,
            signature,
        })
    }

    /// Restore the original signature after checking the row's generation and
    /// epoch. Call [`Self::verify`] before decrypting or applying the record.
    ///
    /// # Errors
    /// Invalid record shape, epoch or signature encoding.
    pub fn from_parts(scope: &Scope, epoch: u32, record: Record, signature: &[u8]) -> Result<Self> {
        validate(scope, epoch, &record)?;
        Ok(Self {
            scope: *scope,
            epoch,
            record,
            signature: Signature::from_bytes(signature)?,
        })
    }

    /// Parse in the expected scope and epoch, without granting authority.
    ///
    /// # Errors
    /// Malformed, oversized, noncanonical or differently scoped packet.
    pub fn from_cbor(bytes: &[u8], scope: &Scope, epoch: u32) -> Result<Self> {
        let (body, signature) = wire::unpack(WHAT, bytes, MAX_BODY)?;
        let (found, key_epoch, record): (WireScope, u32, &ByteSlice) = wire::decode(WHAT, body)?;
        scope.check(found)?;
        if epoch == 0 || key_epoch != epoch {
            return Err(Error::Signature);
        }
        Self::from_parts(scope, epoch, decode_record(record)?, signature)
    }

    /// Serialize with the original signature.
    ///
    /// # Errors
    /// Failure to encode the bounded revision.
    pub fn to_cbor(&self) -> Result<Vec<u8>> {
        wire::packet(
            &body(&self.scope, self.epoch, &self.record)?,
            &self.signature,
        )
    }

    /// Check the revision under the device certified for this position.
    ///
    /// # Errors
    /// Wrong scope, epoch, author or signature.
    pub fn verify(
        self,
        scope: &Scope,
        epoch: u32,
        certified: &CertifiedDevice,
    ) -> Result<VerifiedRevision> {
        if self.scope != *scope
            || self.epoch != epoch
            || certified.scope() != scope
            || self.record.device != certified.device_id()
        {
            return Err(Error::Signature);
        }
        wire::verify(
            certified.device_key(),
            certified.signer(),
            Purpose::Record,
            &body(scope, epoch, &self.record)?,
            &self.signature,
        )?;
        Ok(VerifiedRevision {
            signed: self,
            cert_digest: certified.digest,
        })
    }

    #[must_use]
    pub fn record(&self) -> &Record {
        &self.record
    }

    #[must_use]
    pub fn signature(&self) -> &Signature {
        &self.signature
    }

    #[must_use]
    pub fn scope(&self) -> &Scope {
        &self.scope
    }

    #[must_use]
    pub fn epoch(&self) -> u32 {
        self.epoch
    }
}

/// A checked revision, bound to the exact certificate used at verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRevision {
    signed: SignedRevision,
    cert_digest: [u8; 32],
}

impl VerifiedRevision {
    /// Compare with the pinned certificate at commit, even if the device ID matches.
    #[must_use]
    pub fn cert_digest(&self) -> [u8; 32] {
        self.cert_digest
    }
}

impl Deref for VerifiedRevision {
    type Target = SignedRevision;

    fn deref(&self) -> &SignedRevision {
        &self.signed
    }
}
