//! Fixed-arity CBOR. Compare the canonical encoding directly against the
//! input so checking a large packet does not allocate another copy.

use minicbor::{CborLen, Decode, Decoder, Encode, bytes::ByteSlice, encode::Write};
use rs_pass_crypto::{
    Purpose,
    signature_v2::{Signature, SignerId, SigningKey, VerifyingKey},
};

use crate::{Error, Result, decode_error, format_error};

pub(super) fn bytes(input: &[u8]) -> &ByteSlice {
    input.into()
}

pub(super) fn encode(value: impl Encode<()> + CborLen<()>) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(minicbor::len(&value));
    minicbor::encode(value, &mut out).map_err(|_| format_error("v2", "cannot encode"))?;
    Ok(out)
}

struct Canonical<'a>(&'a [u8]);

impl Write for Canonical<'_> {
    type Error = ();

    fn write_all(&mut self, buf: &[u8]) -> Result<(), ()> {
        self.0 = self.0.strip_prefix(buf).ok_or(())?;
        Ok(())
    }
}

pub(super) fn canonical(what: &'static str, input: &[u8], value: impl Encode<()>) -> Result<()> {
    let mut remaining = Canonical(input);
    if minicbor::encode(value, &mut remaining).is_err() || !remaining.0.is_empty() {
        return Err(format_error(what, "noncanonical CBOR"));
    }
    Ok(())
}

pub(super) fn decode<'a, T: Decode<'a, ()> + Encode<()>>(
    what: &'static str,
    input: &'a [u8],
) -> Result<T> {
    let mut decoder = Decoder::new(input);
    let value: T = decoder.decode().map_err(|e| decode_error(what, &e))?;
    if decoder.position() != input.len() {
        return Err(format_error(what, "trailing bytes"));
    }
    canonical(what, input, &value)?;
    Ok(value)
}

pub(super) fn packet(body: &[u8], signature: &Signature) -> Result<Vec<u8>> {
    encode((bytes(body), bytes(signature.as_bytes())))
}

pub(super) fn unpack<'a>(
    what: &'static str,
    input: &'a [u8],
    limit: usize,
) -> Result<(&'a [u8], &'a [u8])> {
    if input.len() > limit {
        return Err(format_error(what, "packet too large"));
    }
    let (body, signature): (&ByteSlice, &ByteSlice) = decode(what, input)?;
    if signature.len() != Signature::LEN {
        return Err(format_error(what, "invalid signature length"));
    }
    Ok((body, signature))
}

pub(super) fn sign(
    key: &SigningKey,
    signer: SignerId,
    purpose: Purpose,
    body: &[u8],
) -> Result<Signature> {
    let signature = key.sign(purpose, body)?;
    // The signing key keeps its typed ID private. Check the requested role
    // and ID before releasing any newly signed bytes.
    verify(&key.verifying_key(), signer, purpose, body, &signature)?;
    Ok(signature)
}

pub(super) fn verify(
    key: &VerifyingKey,
    signer: SignerId,
    purpose: Purpose,
    body: &[u8],
    signature: &Signature,
) -> Result<()> {
    key.verify(signer, purpose, body, signature)
        .map_err(|_| Error::Signature)
}
