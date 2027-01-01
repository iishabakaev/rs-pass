//! JSON adapter (`serde_json`, key order preserved). Output: 2-space indent, trailing newline.

use serde_json::{Map, Number, Value};

use crate::document::{Document, Node};
use crate::leaf::Scalar;
use crate::path::{Path, Segment};
use crate::{Error, Format, Result};

pub(crate) struct JsonDoc(Node);

fn parse_error(e: &serde_json::Error) -> Error {
    Error::Parse {
        format: Format::Json,
        reason: format!("line {}, column {}", e.line(), e.column()),
    }
}

fn to_node(value: Value) -> Node {
    match value {
        Value::Object(map) => Node::Map(map.into_iter().map(|(k, v)| (k, to_node(v))).collect()),
        Value::Array(items) => Node::List(items.into_iter().map(to_node).collect()),
        Value::String(s) => Node::Leaf(Scalar::Str(s)),
        Value::Bool(b) => Node::Leaf(Scalar::Bool(b)),
        Value::Null => Node::Leaf(Scalar::Null),
        Value::Number(n) if n.is_i64() || n.is_u64() => Node::Leaf(Scalar::Int(n.to_string())),
        Value::Number(n) => Node::Leaf(Scalar::Float(n.to_string())),
    }
}

fn to_value(node: &Node) -> Result<Value> {
    Ok(match node {
        Node::Map(entries) => {
            let mut map = Map::new();
            for (k, v) in entries {
                map.insert(k.clone(), to_value(v)?);
            }
            Value::Object(map)
        }
        Node::List(items) => Value::Array(items.iter().map(to_value).collect::<Result<_>>()?),
        Node::Leaf(Scalar::Str(s)) => Value::String(s.clone()),
        Node::Leaf(Scalar::Bool(b)) => Value::Bool(*b),
        Node::Leaf(Scalar::Null) => Value::Null,
        Node::Leaf(Scalar::Int(s) | Scalar::Float(s)) => {
            let parsed: Number = s
                .parse()
                .map_err(|_| Error::Unsupported("number".to_owned()))?;
            Value::Number(parsed)
        }
        Node::Leaf(Scalar::Bytes(_)) => return Err(Error::Unsupported("binary value".to_owned())),
    })
}

impl JsonDoc {
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self> {
        let value: Value = serde_json::from_slice(bytes).map_err(|e| parse_error(&e))?;
        if !value.is_object() {
            return Err(Error::Parse {
                format: Format::Json,
                reason: "top level must be an object".to_owned(),
            });
        }
        Ok(Self(to_node(value)))
    }
}

impl Document for JsonDoc {
    fn leaves(&self) -> Vec<(Path, Scalar)> {
        let mut out = Vec::new();
        self.0.leaves(&mut Vec::new(), &mut out);
        out
    }

    fn set(&mut self, path: &[Segment], value: Scalar) -> Result<()> {
        self.0.set(path, value)
    }

    fn meta(&self) -> Option<String> {
        self.0.meta()
    }

    fn set_meta(&mut self, meta: Option<String>) {
        self.0.set_meta(meta);
    }

    fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut out = serde_json::to_vec_pretty(&to_value(&self.0)?)
            .map_err(|_| Error::Unsupported("JSON output".to_owned()))?;
        out.push(b'\n');
        Ok(out)
    }
}
