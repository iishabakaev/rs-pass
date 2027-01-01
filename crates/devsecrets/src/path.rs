//! Document paths: segments of map keys and array indices, CBOR-encoded for AAD and digest.

use minicbor::data::Type;
use minicbor::decode::{Decoder, Error as DecodeError};
use minicbor::encode::{Encoder, Error as EncodeError, Write};
use minicbor::{CborLen, Decode, Encode};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Segment {
    Key(String),
    Index(u64),
}

pub type Path = Vec<Segment>;

impl<C> Encode<C> for Segment {
    fn encode<W: Write>(&self, e: &mut Encoder<W>, _: &mut C) -> Result<(), EncodeError<W::Error>> {
        match self {
            Self::Key(k) => e.str(k)?.ok(),
            Self::Index(i) => e.u64(*i)?.ok(),
        }
    }
}

impl<'b, C> Decode<'b, C> for Segment {
    fn decode(d: &mut Decoder<'b>, _: &mut C) -> Result<Self, DecodeError> {
        match d.datatype()? {
            Type::String => Ok(Self::Key(d.str()?.to_owned())),
            _ => Ok(Self::Index(d.u64()?)),
        }
    }
}

impl<C> CborLen<C> for Segment {
    fn cbor_len(&self, ctx: &mut C) -> usize {
        match self {
            Self::Key(k) => k.as_str().cbor_len(ctx),
            Self::Index(i) => i.cbor_len(ctx),
        }
    }
}

pub(crate) fn path_cbor(path: &[Segment]) -> Vec<u8> {
    minicbor::to_vec(path).unwrap_or_default()
}

/// `a.b[2]` for messages; never contains values.
pub(crate) fn show(path: &[Segment]) -> String {
    let mut out = String::new();
    for s in path {
        match s {
            Segment::Key(k) => {
                if !out.is_empty() {
                    out.push('.');
                }
                out.push_str(k);
            }
            Segment::Index(i) => {
                out.push('[');
                out.push_str(&i.to_string());
                out.push(']');
            }
        }
    }
    out
}
