//! TOML adapter on `toml_edit`: comments, whitespace and key order survive. Date-times are
//! refused (no plaintext representation that round-trips through `ENC[…]` yet).

use toml_edit::{DocumentMut, Item, Table, Value};

use crate::document::{Document, META_KEY};
use crate::leaf::Scalar;
use crate::path::{Path, Segment, show};
use crate::{Error, Format, Result};

pub(crate) struct TomlDoc(DocumentMut);

fn parse_error(reason: impl Into<String>) -> Error {
    Error::Parse {
        format: Format::Toml,
        reason: reason.into(),
    }
}

fn scalar_of(value: &Value) -> Option<Scalar> {
    Some(match value {
        Value::String(s) => Scalar::Str(s.value().clone()),
        Value::Integer(i) => Scalar::Int(i.display_repr().trim().to_owned()),
        Value::Float(f) => Scalar::Float(f.display_repr().trim().to_owned()),
        Value::Boolean(b) => Scalar::Bool(*b.value()),
        Value::Datetime(_) | Value::Array(_) | Value::InlineTable(_) => return None,
    })
}

fn walk_value(value: &Value, path: &mut Path, out: &mut Vec<(Path, Scalar)>) -> Result<()> {
    match value {
        Value::Array(items) => {
            for (i, v) in items.iter().enumerate() {
                path.push(Segment::Index(i as u64));
                walk_value(v, path, out)?;
                path.pop();
            }
        }
        Value::InlineTable(table) => {
            for (k, v) in table {
                path.push(Segment::Key(k.to_owned()));
                walk_value(v, path, out)?;
                path.pop();
            }
        }
        Value::Datetime(_) => {
            return Err(Error::Unsupported(format!("date-time at {}", show(path))));
        }
        scalar => out.extend(scalar_of(scalar).map(|s| (path.clone(), s))),
    }
    Ok(())
}

fn walk_table(table: &Table, path: &mut Path, out: &mut Vec<(Path, Scalar)>) -> Result<()> {
    for (k, item) in table {
        if path.is_empty() && k == META_KEY {
            continue;
        }
        path.push(Segment::Key(k.to_owned()));
        walk_item(item, path, out)?;
        path.pop();
    }
    Ok(())
}

fn walk_item(item: &Item, path: &mut Path, out: &mut Vec<(Path, Scalar)>) -> Result<()> {
    match item {
        Item::None => Ok(()),
        Item::Value(v) => walk_value(v, path, out),
        Item::Table(t) => walk_table(t, path, out),
        Item::ArrayOfTables(tables) => {
            for (i, t) in tables.iter().enumerate() {
                path.push(Segment::Index(i as u64));
                walk_table(t, path, out)?;
                path.pop();
            }
            Ok(())
        }
    }
}

/// New value for `scalar`; numbers re-parse from their written text (keeps `1_000`, `0xff`).
fn value_of(scalar: &Scalar) -> Result<Value> {
    let number = |text: &str| {
        text.parse::<Value>()
            .map_err(|_| Error::Unsupported("number".to_owned()))
    };
    match scalar {
        Scalar::Str(s) => Ok(Value::from(s.as_str())),
        Scalar::Int(t) | Scalar::Float(t) => number(t),
        Scalar::Bool(b) => Ok(Value::from(*b)),
        Scalar::Null | Scalar::Bytes(_) => Err(Error::Unsupported("value type".to_owned())),
    }
}

/// Mutable position while descending a path.
enum Slot<'a> {
    Item(&'a mut Item),
    Table(&'a mut Table),
    Value(&'a mut Value),
}

fn step<'a>(slot: Slot<'a>, segment: &Segment) -> Option<Slot<'a>> {
    match (slot, segment) {
        (Slot::Item(Item::Table(t)) | Slot::Table(t), Segment::Key(k)) => {
            t.get_mut(k).map(Slot::Item)
        }
        (Slot::Item(Item::ArrayOfTables(a)), Segment::Index(i)) => {
            a.get_mut(usize::try_from(*i).ok()?).map(Slot::Table)
        }
        (Slot::Item(Item::Value(v)), seg) => step(Slot::Value(v), seg),
        (Slot::Value(Value::InlineTable(t)), Segment::Key(k)) => t.get_mut(k).map(Slot::Value),
        (Slot::Value(Value::Array(a)), Segment::Index(i)) => {
            a.get_mut(usize::try_from(*i).ok()?).map(Slot::Value)
        }
        _ => None,
    }
}

impl TomlDoc {
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self> {
        let text = core::str::from_utf8(bytes).map_err(|_| parse_error("not UTF-8"))?;
        let doc: DocumentMut = text.parse().map_err(|e: toml_edit::TomlError| {
            parse_error(e.span().map_or_else(
                || "syntax error".to_owned(),
                |s| format!("syntax error at byte {}", s.start),
            ))
        })?;
        walk_table(doc.as_table(), &mut Vec::new(), &mut Vec::new())?;
        Ok(Self(doc))
    }
}

impl Document for TomlDoc {
    fn leaves(&self) -> Vec<(Path, Scalar)> {
        let mut out = Vec::new();
        // Date-times were refused at parse time, so the walk cannot fail here.
        let _ = walk_table(self.0.as_table(), &mut Vec::new(), &mut out);
        out
    }

    fn set(&mut self, path: &[Segment], scalar: Scalar) -> Result<()> {
        let missing = || Error::Unsupported(show(path));
        let mut slot = Slot::Item(self.0.as_item_mut());
        for segment in path {
            slot = step(slot, segment).ok_or_else(missing)?;
        }
        let target = match slot {
            Slot::Item(Item::Value(v)) | Slot::Value(v) => v,
            Slot::Item(_) | Slot::Table(_) => return Err(missing()),
        };
        let decor = target.decor().clone();
        *target = value_of(&scalar)?;
        *target.decor_mut() = decor;
        Ok(())
    }

    fn meta(&self) -> Option<String> {
        self.0
            .get(META_KEY)
            .and_then(Item::as_str)
            .map(str::to_owned)
    }

    fn set_meta(&mut self, meta: Option<String>) {
        match meta {
            Some(m) => {
                self.0.insert(META_KEY, toml_edit::value(m));
            }
            None => {
                self.0.remove(META_KEY);
            }
        }
    }

    fn to_bytes(&self) -> Result<Vec<u8>> {
        Ok(self.0.to_string().into_bytes())
    }
}
