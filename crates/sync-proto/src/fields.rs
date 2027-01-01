//! `Item` as a flat map of field id → encoded value, and back.
//!
//! Works on the model's CBOR encoding, so fields added to the model later merge without
//! code here changing.

use std::collections::BTreeMap;

use minicbor::Decoder;
use minicbor::data::Type;
use rs_pass_model::Item;
use zeroize::Zeroizing;

use crate::clock::FieldId;
use crate::{Result, format_error};

/// `Item` map key of `kind`.
pub(crate) const KIND: u32 = 9;
/// The kind variant itself.
pub(crate) const VARIANT: FieldId = FieldId {
    top: KIND,
    sub: None,
};

pub(crate) type Value = Zeroizing<Vec<u8>>;

/// Present fields only; an absent field is `None` in the model.
#[derive(Default)]
pub(crate) struct Fields(pub(crate) BTreeMap<FieldId, Value>);

impl Fields {
    pub(crate) fn get(&self, field: FieldId) -> Option<&[u8]> {
        self.0.get(&field).map(|v| v.as_slice())
    }
}

pub(crate) fn encode(item: &Item) -> Result<Value> {
    let mut out = Zeroizing::new(Vec::with_capacity(minicbor::len(item)));
    minicbor::encode(item, &mut *out).map_err(|_| format_error("item", "encode failed"))?;
    Ok(out)
}

fn bad(reason: &str) -> crate::Error {
    format_error("item encoding", reason.to_owned())
}

fn map_len(d: &mut Decoder<'_>) -> Result<u64> {
    d.map()
        .map_err(|_| bad("expected map"))?
        .ok_or_else(|| bad("indefinite map"))
}

/// Raw bytes of the next value.
fn raw<'b>(d: &mut Decoder<'b>, bytes: &'b [u8]) -> Result<&'b [u8]> {
    let start = d.position();
    d.skip().map_err(|_| bad("truncated value"))?;
    bytes
        .get(start..d.position())
        .ok_or_else(|| bad("value out of range"))
}

pub(crate) fn decompose(item: &Item) -> Result<Fields> {
    let bytes = encode(item)?;
    let mut d = Decoder::new(&bytes);
    let mut fields = Fields::default();
    for _ in 0..map_len(&mut d)? {
        let top = d.u32().map_err(|_| bad("non-integer key"))?;
        if top == KIND {
            kind(&mut d, &bytes, &mut fields)?;
        } else {
            let value = raw(&mut d, &bytes)?;
            fields
                .0
                .insert(FieldId { top, sub: None }, Zeroizing::new(value.to_vec()));
        }
    }
    Ok(fields)
}

/// `kind` = `[variant, [ {sub-fields} ]]`.
fn kind<'b>(d: &mut Decoder<'b>, bytes: &'b [u8], fields: &mut Fields) -> Result<()> {
    if d.array().map_err(|_| bad("kind not an array"))? != Some(2) {
        return Err(bad("kind arity"));
    }
    let variant = raw(d, bytes)?;
    fields.0.insert(VARIANT, Zeroizing::new(variant.to_vec()));
    if d.datatype().map_err(|_| bad("truncated kind"))? == Type::Array
        && d.array().map_err(|_| bad("kind payload"))? != Some(1)
    {
        return Err(bad("kind payload arity"));
    }
    for _ in 0..map_len(d)? {
        let sub = d.u32().map_err(|_| bad("non-integer key"))?;
        let value = raw(d, bytes)?;
        fields.0.insert(
            FieldId {
                top: KIND,
                sub: Some(sub),
            },
            Zeroizing::new(value.to_vec()),
        );
    }
    Ok(())
}

fn header(
    out: &mut Vec<u8>,
    write: impl FnOnce(
        &mut minicbor::Encoder<&mut Vec<u8>>,
    ) -> Result<(), minicbor::encode::Error<core::convert::Infallible>>,
) -> Result<()> {
    write(&mut minicbor::Encoder::new(out)).map_err(|_| bad("encode failed"))
}

fn len(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

pub(crate) fn compose(fields: &Fields) -> Result<Item> {
    let top: Vec<(&FieldId, &Value)> = fields.0.iter().filter(|(f, _)| f.top != KIND).collect();
    let subs: Vec<(u32, &Value)> = fields
        .0
        .iter()
        .filter_map(|(f, v)| (f.top == KIND).then_some(f.sub).flatten().map(|s| (s, v)))
        .collect();
    let variant = fields.get(VARIANT).ok_or_else(|| bad("missing kind"))?;
    // Include all headers up front so growth never frees a partial plaintext copy.
    let capacity = 32 + fields.0.values().map(|v| v.len() + 9).sum::<usize>();
    let mut out = Zeroizing::new(Vec::with_capacity(capacity));
    header(&mut out, |e| e.map(len(top.len() + 1)).map(|_| ()))?;
    let mut kind_written = false;
    for (field, value) in &top {
        if !kind_written && field.top > KIND {
            write_kind(&mut out, variant, &subs)?;
            kind_written = true;
        }
        header(&mut out, |e| e.u32(field.top).map(|_| ()))?;
        out.extend_from_slice(value);
    }
    if !kind_written {
        write_kind(&mut out, variant, &subs)?;
    }
    minicbor::decode(&out).map_err(|_| bad("merged item does not decode"))
}

fn write_kind(out: &mut Vec<u8>, variant: &[u8], subs: &[(u32, &Value)]) -> Result<()> {
    header(out, |e| e.u32(KIND)?.array(2).map(|_| ()))?;
    out.extend_from_slice(variant);
    header(out, |e| e.array(1)?.map(len(subs.len())).map(|_| ()))?;
    for (sub, value) in subs {
        header(out, |e| e.u32(*sub).map(|_| ()))?;
        out.extend_from_slice(value);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use rs_pass_model::{Card, ItemId, ItemKind, Login, SecretText, Timestamp, VaultId};

    use super::*;

    fn item(kind: ItemKind) -> Item {
        Item {
            id: ItemId::from_bytes([1; 16]),
            vault_id: VaultId::from_bytes([2; 16]),
            title: "t".into(),
            tags: vec!["a".into()],
            favorite: true,
            notes: Some(SecretText::from("n".to_owned())),
            custom: Vec::new(),
            created: Timestamp(1),
            modified: Timestamp(2),
            kind,
            deleted_at: None,
            attachments: rs_pass_model::Attachments::default(),
        }
    }

    fn bytes(item: &Item) -> Result<Vec<u8>> {
        Ok(encode(item)?.to_vec())
    }

    #[test]
    fn decompose_compose_is_identity() -> Result<()> {
        for kind in [
            ItemKind::Login(Login {
                username: Some("u".into()),
                ..Login::default()
            }),
            ItemKind::Card(Card {
                brand: Some("visa".into()),
                ..Card::default()
            }),
        ] {
            let original = item(kind);
            let back = compose(&decompose(&original)?)?;
            assert_eq!(bytes(&back)?, bytes(&original)?);
        }
        Ok(())
    }

    #[test]
    fn login_fields_are_separate() -> Result<()> {
        let fields = decompose(&item(ItemKind::Login(Login {
            username: Some("u".into()),
            password: Some(SecretText::from("p".to_owned())),
            ..Login::default()
        })))?;
        assert!(
            fields
                .get(FieldId {
                    top: KIND,
                    sub: Some(1)
                })
                .is_some()
        );
        assert!(
            fields
                .get(FieldId {
                    top: KIND,
                    sub: Some(2)
                })
                .is_some()
        );
        assert!(fields.get(FieldId { top: 10, sub: None }).is_none());
        Ok(())
    }
}
