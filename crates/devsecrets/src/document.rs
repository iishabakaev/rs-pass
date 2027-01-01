//! Format adapters behind one interface: leaves in document order, set a leaf, metadata.

use crate::leaf::Scalar;
use crate::path::{Path, Segment, show};
use crate::{Error, Format, Result};

/// Key holding the metadata block in map-rooted formats.
pub(crate) const META_KEY: &str = "rs_pass";

pub(crate) trait Document {
    /// Leaves in document order; the metadata block is not a leaf.
    fn leaves(&self) -> Vec<(Path, Scalar)>;
    /// Replace the leaf at `path` (it exists).
    fn set(&mut self, path: &[Segment], value: Scalar) -> Result<()>;
    fn meta(&self) -> Option<String>;
    fn set_meta(&mut self, meta: Option<String>);
    fn to_bytes(&self) -> Result<Vec<u8>>;
}

pub(crate) fn parse(format: Format, bytes: &[u8]) -> Result<Box<dyn Document>> {
    Ok(match format {
        Format::Json => Box::new(crate::json::JsonDoc::parse(bytes)?),
        Format::Env => Box::new(crate::env::EnvDoc::parse(bytes)?),
        Format::Binary => Box::new(crate::binary::BinaryDoc::parse(bytes)),
        Format::Yaml => Box::new(crate::yaml::YamlDoc::parse(bytes)?),
        Format::Toml => Box::new(crate::toml::TomlDoc::parse(bytes)?),
        Format::Ini => Box::new(crate::ini::IniDoc::parse(bytes)?),
    })
}

/// Ordered tree shared by JSON and YAML.
#[derive(Debug, Clone)]
pub(crate) enum Node {
    Map(Vec<(String, Node)>),
    List(Vec<Node>),
    Leaf(Scalar),
}

impl Node {
    pub(crate) fn leaves(&self, prefix: &mut Path, out: &mut Vec<(Path, Scalar)>) {
        match self {
            Self::Leaf(s) => out.push((prefix.clone(), s.clone())),
            Self::Map(entries) => {
                for (k, v) in entries {
                    if prefix.is_empty() && k == META_KEY {
                        continue;
                    }
                    prefix.push(Segment::Key(k.clone()));
                    v.leaves(prefix, out);
                    prefix.pop();
                }
            }
            Self::List(items) => {
                for (i, v) in items.iter().enumerate() {
                    prefix.push(Segment::Index(i as u64));
                    v.leaves(prefix, out);
                    prefix.pop();
                }
            }
        }
    }

    pub(crate) fn set(&mut self, path: &[Segment], value: Scalar) -> Result<()> {
        let missing = || Error::Unsupported(show(path));
        let Some((first, rest)) = path.split_first() else {
            *self = Self::Leaf(value);
            return Ok(());
        };
        let child = match (self, first) {
            (Self::Map(entries), Segment::Key(k)) => {
                entries.iter_mut().find(|(key, _)| key == k).map(|(_, v)| v)
            }
            (Self::List(items), Segment::Index(i)) => {
                usize::try_from(*i).ok().and_then(|i| items.get_mut(i))
            }
            _ => None,
        };
        child.ok_or_else(missing)?.set(rest, value)
    }

    /// Root map entry `rs_pass`.
    pub(crate) fn meta(&self) -> Option<String> {
        let Self::Map(entries) = self else {
            return None;
        };
        entries.iter().find_map(|(k, v)| match v {
            Self::Leaf(Scalar::Str(s)) if k == META_KEY => Some(s.clone()),
            _ => None,
        })
    }

    pub(crate) fn set_meta(&mut self, meta: Option<String>) {
        let Self::Map(entries) = self else { return };
        entries.retain(|(k, _)| k != META_KEY);
        if let Some(m) = meta {
            entries.push((META_KEY.to_owned(), Self::Leaf(Scalar::Str(m))));
        }
    }
}
