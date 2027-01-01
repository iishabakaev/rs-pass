//! `.env` adapter: `KEY=value` lines; comments and blank lines kept; metadata in
//! `# rs-pass: <base64url>` lines at the end.

use crate::document::Document;
use crate::leaf::Scalar;
use crate::path::{Path, Segment};
use crate::{Error, Format, Result};

const META_PREFIX: &str = "# rs-pass: ";

enum Line {
    /// Comment, blank or `export`-less passthrough.
    Other(String),
    Pair {
        export: bool,
        key: String,
        value: String,
        quote: Option<char>,
    },
}

pub(crate) struct EnvDoc {
    lines: Vec<Line>,
    meta: Option<String>,
}

fn parse_error(line: usize, reason: &str) -> Error {
    Error::Parse {
        format: Format::Env,
        reason: format!("line {line}: {reason}"),
    }
}

fn unquote(raw: &str, line: usize) -> Result<(String, Option<char>)> {
    let raw = raw.trim();
    for q in ['"', '\''] {
        if let Some(inner) = raw.strip_prefix(q) {
            let inner = inner
                .strip_suffix(q)
                .ok_or_else(|| parse_error(line, "unterminated quote"))?;
            let value = if q == '"' {
                inner.replace("\\n", "\n").replace("\\\"", "\"")
            } else {
                inner.to_owned()
            };
            return Ok((value, Some(q)));
        }
    }
    let value = raw.split_once(" #").map_or(raw, |(v, _)| v).trim_end();
    Ok((value.to_owned(), None))
}

impl EnvDoc {
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self> {
        let text = core::str::from_utf8(bytes).map_err(|_| parse_error(0, "not UTF-8"))?;
        let mut lines = Vec::new();
        let mut meta = String::new();
        for (n, raw) in text.lines().enumerate() {
            let trimmed = raw.trim();
            if let Some(m) = trimmed.strip_prefix(META_PREFIX) {
                meta.push_str(m.trim());
                continue;
            }
            if trimmed.is_empty() || trimmed.starts_with('#') {
                lines.push(Line::Other(raw.to_owned()));
                continue;
            }
            let (export, rest) = trimmed
                .strip_prefix("export ")
                .map_or((false, trimmed), |r| (true, r.trim_start()));
            let (key, raw_value) = rest
                .split_once('=')
                .ok_or_else(|| parse_error(n + 1, "expected KEY=value"))?;
            let key = key.trim();
            if key.is_empty()
                || !key
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-')
            {
                return Err(parse_error(n + 1, "invalid key"));
            }
            let (value, quote) = unquote(raw_value, n + 1)?;
            lines.push(Line::Pair {
                export,
                key: key.to_owned(),
                value,
                quote,
            });
        }
        Ok(Self {
            lines,
            meta: (!meta.is_empty()).then_some(meta),
        })
    }
}

fn quote_value(value: &str, quote: Option<char>) -> String {
    let needs = value.contains([' ', '#', '"', '\'', '\n']) || value.is_empty() && quote.is_some();
    match (quote, needs) {
        (Some('\''), _) if !value.contains('\'') => format!("'{value}'"),
        (Some(_), _) | (None, true) => {
            format!("\"{}\"", value.replace('"', "\\\"").replace('\n', "\\n"))
        }
        (None, false) => value.to_owned(),
    }
}

impl Document for EnvDoc {
    fn leaves(&self) -> Vec<(Path, Scalar)> {
        self.lines
            .iter()
            .filter_map(|l| match l {
                Line::Pair { key, value, .. } => {
                    Some((vec![Segment::Key(key.clone())], Scalar::Str(value.clone())))
                }
                Line::Other(_) => None,
            })
            .collect()
    }

    fn set(&mut self, path: &[Segment], new: Scalar) -> Result<()> {
        let [Segment::Key(target)] = path else {
            return Err(Error::Unsupported(crate::path::show(path)));
        };
        let text = new
            .text()
            .ok_or_else(|| Error::Unsupported(target.clone()))?;
        for line in &mut self.lines {
            if let Line::Pair { key, value, .. } = line
                && key == target
            {
                *value = text;
                return Ok(());
            }
        }
        Err(Error::Unsupported(target.clone()))
    }

    fn meta(&self) -> Option<String> {
        self.meta.clone()
    }

    fn set_meta(&mut self, meta: Option<String>) {
        self.meta = meta;
    }

    fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut out = String::new();
        for line in &self.lines {
            match line {
                Line::Other(raw) => out.push_str(raw),
                Line::Pair {
                    export,
                    key,
                    value,
                    quote,
                } => {
                    if *export {
                        out.push_str("export ");
                    }
                    out.push_str(key);
                    out.push('=');
                    out.push_str(&quote_value(value, *quote));
                }
            }
            out.push('\n');
        }
        if let Some(meta) = &self.meta {
            // Wrapped at 76 columns so the block stays readable in diffs.
            for chunk in meta.as_bytes().chunks(76) {
                out.push_str(META_PREFIX);
                out.push_str(&String::from_utf8_lossy(chunk));
                out.push('\n');
            }
        }
        Ok(out.into_bytes())
    }
}
