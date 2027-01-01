//! Strict, case-sensitive INI on `ini_core`; normalized output, literal values.

use std::collections::BTreeSet;
use std::io::Write as _;

use ini_core::{Item, Parser};
use zeroize::Zeroizing;

use crate::document::{Document, META_KEY};
use crate::leaf::Scalar;
use crate::path::{Path, Segment};
use crate::{Error, Format, Result};

struct Section {
    name: Option<String>,
    entries: Vec<(String, Zeroizing<String>)>,
}

pub(crate) struct IniDoc {
    sections: Vec<Section>,
    meta: Option<String>,
}

fn parse_error(reason: impl Into<String>) -> Error {
    Error::Parse {
        format: Format::Ini,
        reason: reason.into(),
    }
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && !name.contains(['[', ']', '=', ':', '\\'])
        && !name.chars().any(char::is_control)
}

fn valid_value(value: &str) -> bool {
    value.trim() == value
        && !value.ends_with('\\')
        && !value.chars().any(|c| c.is_control() && c != '\t')
}

/// Normalize padding and hash comments before the library's line-oriented parser.
fn normalized_lines(text: &str) -> Result<Zeroizing<String>> {
    let mut out = Zeroizing::new(String::new());
    for (index, raw) in text.lines().enumerate() {
        if raw.contains('\r') {
            return Err(parse_error(format!(
                "invalid line ending at line {}",
                index + 1
            )));
        }
        let line = raw.trim();
        if !line.starts_with('#') {
            out.push_str(line);
        }
        out.push('\n');
    }
    Ok(out)
}

impl IniDoc {
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self> {
        let text = core::str::from_utf8(bytes).map_err(|_| parse_error("not UTF-8"))?;
        let input = normalized_lines(text)?;
        let mut doc = Self {
            sections: vec![Section {
                name: None,
                entries: Vec::new(),
            }],
            meta: None,
        };
        let mut sections = BTreeSet::new();
        let mut keys = BTreeSet::new();
        for item in Parser::new(&input) {
            match item {
                Item::Section(name) => {
                    let name = name.trim();
                    if !valid_name(name) || !sections.insert(name) {
                        return Err(parse_error("duplicate or invalid section"));
                    }
                    keys.clear();
                    doc.sections.push(Section {
                        name: Some(name.to_owned()),
                        entries: Vec::new(),
                    });
                }
                Item::Property(key, Some(value)) => {
                    let (key, value) = (key.trim(), value.trim());
                    if !valid_name(key) || !keys.insert(key) {
                        return Err(parse_error("duplicate or invalid key"));
                    }
                    if !valid_value(value) {
                        return Err(parse_error("unrepresentable single-line value"));
                    }
                    let section = doc
                        .sections
                        .last_mut()
                        .ok_or_else(|| parse_error("missing section"))?;
                    if section.name.is_none() && key == META_KEY {
                        doc.meta = Some(value.to_owned());
                    } else {
                        section
                            .entries
                            .push((key.to_owned(), Zeroizing::new(value.to_owned())));
                    }
                }
                Item::Error(_) | Item::Property(_, None) => {
                    return Err(parse_error("invalid single-line entry"));
                }
                Item::Blank | Item::Comment(_) | Item::SectionEnd => {}
            }
        }
        Ok(doc)
    }
}

impl Document for IniDoc {
    fn leaves(&self) -> Vec<(Path, Scalar)> {
        let mut out = Vec::new();
        for section in &self.sections {
            for (key, value) in &section.entries {
                let mut path = Vec::new();
                if let Some(section) = &section.name {
                    path.push(Segment::Key(section.clone()));
                }
                path.push(Segment::Key(key.clone()));
                out.push((path, Scalar::Str(value.to_string())));
            }
        }
        out
    }

    fn set(&mut self, path: &[Segment], value: Scalar) -> Result<()> {
        let (section, key) = match path {
            [Segment::Key(key)] => (None, key),
            [Segment::Key(section), Segment::Key(key)] => (Some(section.as_str()), key),
            _ => return Err(parse_error("invalid value path")),
        };
        let Scalar::Str(text) = value else {
            return Err(parse_error("expected string value"));
        };
        let text = Zeroizing::new(text);
        if !valid_value(&text) {
            return Err(parse_error("unrepresentable single-line value"));
        }
        let target = self
            .sections
            .iter_mut()
            .find(|s| s.name.as_deref() == section)
            .and_then(|s| s.entries.iter_mut().find(|(k, _)| k == key))
            .ok_or_else(|| parse_error("missing value path"))?;
        target.1 = text;
        Ok(())
    }

    fn meta(&self) -> Option<String> {
        self.meta.clone()
    }

    fn set_meta(&mut self, meta: Option<String>) {
        self.meta = meta;
    }

    fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        for section in &self.sections {
            if let Some(name) = &section.name {
                if !out.is_empty() {
                    out.push(b'\n');
                }
                write_item(&mut out, Item::Section(name))?;
            }
            for (key, value) in &section.entries {
                write_item(&mut out, Item::Property(key, Some(value.as_str())))?;
            }
            if section.name.is_none()
                && let Some(meta) = &self.meta
            {
                write_item(&mut out, Item::Property(META_KEY, Some(meta)))?;
            }
        }
        Ok(out)
    }
}

fn write_item(out: &mut Vec<u8>, item: Item<'_>) -> Result<()> {
    write!(out, "{item}").map_err(|_| parse_error("cannot serialize INI"))
}
