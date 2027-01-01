//! YAML adapter (`yaml-rust2`): key order kept, comments not. Aliases and tags are refused
//! (aliases expand by copy, so a crafted file could grow exponentially).

use yaml_rust2::parser::{Event, Parser};
use yaml_rust2::yaml::Hash;
use yaml_rust2::{Yaml, YamlEmitter, YamlLoader};

use crate::document::{Document, Node};
use crate::leaf::Scalar;
use crate::path::{Path, Segment};
use crate::{Error, Format, Result};

/// Deepest nesting accepted; deeper input is refused before building the tree.
pub(crate) const MAX_DEPTH: usize = 64;

pub(crate) struct YamlDoc(Node);

pub(crate) fn parse_error(reason: impl Into<String>) -> Error {
    Error::Parse {
        format: Format::Yaml,
        reason: reason.into(),
    }
}

pub(crate) fn scan_error(e: &yaml_rust2::ScanError) -> Error {
    let m = e.marker();
    parse_error(format!(
        "syntax error at line {}, column {}",
        m.line(),
        m.col() + 1
    ))
}

/// Refuse aliases, tags and excessive nesting using the event stream (no tree built yet).
fn check_events(text: &str) -> Result<()> {
    let mut parser = Parser::new_from_str(text);
    let mut depth = 0usize;
    loop {
        let (event, mark) = parser.next_token().map_err(|e| scan_error(&e))?;
        let at = || format!("line {}", mark.line());
        match event {
            Event::StreamEnd => return Ok(()),
            Event::Alias(_) => {
                return Err(parse_error(format!("aliases are not supported ({})", at())));
            }
            Event::Scalar(_, _, _, Some(_))
            | Event::SequenceStart(_, Some(_))
            | Event::MappingStart(_, Some(_)) => {
                return Err(parse_error(format!("tags are not supported ({})", at())));
            }
            Event::SequenceStart(..) | Event::MappingStart(..) => {
                depth += 1;
                if depth > MAX_DEPTH {
                    return Err(parse_error(format!(
                        "nesting deeper than {MAX_DEPTH} ({})",
                        at()
                    )));
                }
            }
            Event::SequenceEnd | Event::MappingEnd => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
}

fn to_node(value: Yaml) -> Result<Node> {
    Ok(match value {
        Yaml::String(s) => Node::Leaf(Scalar::Str(s)),
        Yaml::Integer(i) => Node::Leaf(Scalar::Int(i.to_string())),
        Yaml::Real(r) => Node::Leaf(Scalar::Float(r)),
        Yaml::Boolean(b) => Node::Leaf(Scalar::Bool(b)),
        Yaml::Null => Node::Leaf(Scalar::Null),
        Yaml::Array(items) => Node::List(items.into_iter().map(to_node).collect::<Result<_>>()?),
        Yaml::Hash(map) => {
            let mut entries = Vec::with_capacity(map.len());
            for (k, v) in map {
                let Yaml::String(key) = k else {
                    return Err(parse_error("mapping keys must be strings"));
                };
                entries.push((key, to_node(v)?));
            }
            Node::Map(entries)
        }
        Yaml::Alias(_) | Yaml::BadValue => return Err(parse_error("unsupported value")),
    })
}

fn to_yaml(node: &Node) -> Result<Yaml> {
    Ok(match node {
        Node::Map(entries) => {
            let mut map = Hash::new();
            for (k, v) in entries {
                map.insert(Yaml::String(k.clone()), to_yaml(v)?);
            }
            Yaml::Hash(map)
        }
        Node::List(items) => Yaml::Array(items.iter().map(to_yaml).collect::<Result<_>>()?),
        Node::Leaf(Scalar::Str(s)) => Yaml::String(s.clone()),
        Node::Leaf(Scalar::Int(s)) => s
            .parse()
            .map(Yaml::Integer)
            .map_err(|_| Error::Unsupported("integer".to_owned()))?,
        Node::Leaf(Scalar::Float(s)) => Yaml::Real(s.clone()),
        Node::Leaf(Scalar::Bool(b)) => Yaml::Boolean(*b),
        Node::Leaf(Scalar::Null) => Yaml::Null,
        Node::Leaf(Scalar::Bytes(_)) => return Err(Error::Unsupported("binary value".to_owned())),
    })
}

impl YamlDoc {
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self> {
        let text = core::str::from_utf8(bytes).map_err(|_| parse_error("not UTF-8"))?;
        check_events(text)?;
        let mut docs = YamlLoader::load_from_str(text).map_err(|e| scan_error(&e))?;
        if docs.len() != 1 {
            return Err(parse_error("expected exactly one document"));
        }
        Self::from_yaml(docs.pop().unwrap_or(Yaml::Null))
    }

    pub(crate) fn from_yaml(root: Yaml) -> Result<Self> {
        if !matches!(root, Yaml::Hash(_)) {
            return Err(parse_error("top level must be a mapping"));
        }
        Ok(Self(to_node(root)?))
    }
}

impl Document for YamlDoc {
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
        let mut out = String::new();
        YamlEmitter::new(&mut out)
            .dump(&to_yaml(&self.0)?)
            .map_err(|_| Error::Unsupported("YAML output".to_owned()))?;
        let body = out.strip_prefix("---\n").unwrap_or(&out);
        let mut bytes = body.as_bytes().to_vec();
        bytes.push(b'\n');
        Ok(bytes)
    }
}
