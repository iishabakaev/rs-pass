use minicbor::decode::{Decoder, Error as DecodeError};
use minicbor::encode::{Encoder, Error as EncodeError, Write};
use minicbor::{CborLen, Decode, Encode};
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

/// Secret string field. Zeroized on drop; `Debug` prints `[REDACTED]`.
#[derive(Debug, Clone)]
pub struct SecretText(SecretString);

impl SecretText {
    #[must_use]
    pub fn new(value: SecretString) -> Self {
        Self(value)
    }

    #[must_use]
    pub fn expose(&self) -> &str {
        self.0.expose_secret()
    }
}

impl From<String> for SecretText {
    fn from(value: String) -> Self {
        Self(SecretString::from(value))
    }
}

impl<C> Encode<C> for SecretText {
    fn encode<W: Write>(&self, e: &mut Encoder<W>, _: &mut C) -> Result<(), EncodeError<W::Error>> {
        e.str(self.expose())?.ok()
    }
}

impl<'b, C> Decode<'b, C> for SecretText {
    fn decode(d: &mut Decoder<'b>, _: &mut C) -> Result<Self, DecodeError> {
        d.str().map(|s| Self(SecretString::from(s)))
    }
}

impl<C> CborLen<C> for SecretText {
    fn cbor_len(&self, ctx: &mut C) -> usize {
        self.expose().cbor_len(ctx)
    }
}

/// Secret byte field (private keys). Zeroized on drop; `Debug` prints `[REDACTED]`.
#[derive(Clone)]
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl From<Vec<u8>> for SecretBytes {
    fn from(value: Vec<u8>) -> Self {
        Self(Zeroizing::new(value))
    }
}

impl core::fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl<C> Encode<C> for SecretBytes {
    fn encode<W: Write>(&self, e: &mut Encoder<W>, _: &mut C) -> Result<(), EncodeError<W::Error>> {
        e.bytes(self.expose())?.ok()
    }
}

impl<'b, C> Decode<'b, C> for SecretBytes {
    fn decode(d: &mut Decoder<'b>, _: &mut C) -> Result<Self, DecodeError> {
        d.bytes().map(|b| Self::from(b.to_vec()))
    }
}

impl<C> CborLen<C> for SecretBytes {
    fn cbor_len(&self, ctx: &mut C) -> usize {
        <minicbor::bytes::ByteSlice as CborLen<C>>::cbor_len(self.expose().into(), ctx)
    }
}
