//! Output: item tables, item details, JSON (schema: `docs/product/cli.md` § Output).

use rs_pass_model::{IndexTier, Item, ItemKind, UrlMatch};
use serde::Serialize;
use serde_json::{Map, Value};

use crate::field::{Field, Shape, item_fields};
use crate::kind;

/// Pretty JSON on stdout.
pub(crate) fn json(value: &impl Serialize) -> anyhow::Result<()> {
    outln!("{}", serde_json::to_string_pretty(value)?)?;
    Ok(())
}

#[derive(Debug, Serialize)]
struct UrlOut<'a> {
    url: &'a str,
    rule: &'static str,
}

fn urls(urls: &[UrlMatch]) -> Vec<UrlOut<'_>> {
    urls.iter()
        .map(|u| UrlOut {
            url: &u.url,
            rule: u.rule.name(),
        })
        .collect()
}

#[derive(Debug, Serialize)]
struct Row<'a> {
    id: String,
    #[serde(rename = "type")]
    item_type: &'static str,
    title: &'a str,
    username: Option<&'a str>,
    urls: Vec<UrlOut<'a>>,
    tags: &'a [String],
    favorite: bool,
    trashed: bool,
}

impl<'a> From<&'a IndexTier> for Row<'a> {
    fn from(row: &'a IndexTier) -> Self {
        Self {
            id: row.id.to_string(),
            item_type: kind::name(row.item_type),
            title: &row.title,
            username: row.username.as_deref(),
            urls: urls(&row.urls),
            tags: &row.tags,
            favorite: row.favorite,
            trashed: row.deleted_at.is_some(),
        }
    }
}

pub(crate) fn rows(rows: &[IndexTier], as_json: bool) -> anyhow::Result<()> {
    let rows: Vec<Row<'_>> = rows.iter().map(Row::from).collect();
    if as_json {
        return json(&rows);
    }
    let cells: Vec<Vec<String>> = rows
        .into_iter()
        .map(|row| {
            let star = if row.favorite { " *" } else { "" };
            vec![
                row.id,
                row.item_type.to_owned(),
                row.title.to_owned(),
                format!("{}{star}", row.username.unwrap_or("")),
            ]
        })
        .collect();
    table(&["ID", "TYPE", "TITLE", "USERNAME"], &cells)?;
    Ok(())
}

#[derive(Debug, Serialize)]
struct Detail<'a> {
    id: String,
    #[serde(rename = "type")]
    item_type: &'static str,
    favorite: bool,
    trashed: bool,
    created_ms: i64,
    modified_ms: i64,
    deleted_ms: Option<i64>,
    fields: Map<String, Value>,
    passkeys: Vec<PasskeyOut<'a>>,
}

/// Passkey metadata only; the private key is never printed, not even with `--reveal`.
#[derive(Debug, Serialize)]
struct PasskeyOut<'a> {
    rp_id: &'a str,
    user_name: &'a str,
    created_ms: i64,
    sign_count: u32,
}

fn passkeys(item: &Item) -> Vec<PasskeyOut<'_>> {
    let ItemKind::Login(login) = &item.kind else {
        return Vec::new();
    };
    login
        .passkeys
        .iter()
        .map(|p| PasskeyOut {
            rp_id: &p.rp_id,
            user_name: &p.user_name,
            created_ms: p.created.0,
            sign_count: p.sign_count,
        })
        .collect()
}

/// Non-empty fields keyed by name, in display order: secrets `null` unless `reveal`, lists as
/// arrays, URLs as `{url, rule}`. A custom label that repeats an earlier name is left out (as
/// `--field` cannot reach it either).
fn typed_fields(fields: &[Field<'_>], reveal: bool) -> anyhow::Result<Map<String, Value>> {
    let mut out = Map::new();
    for field in fields {
        let Some(text) = field.value.as_deref() else {
            continue;
        };
        let value = match field.shape {
            _ if field.secret && !reveal => Value::Null,
            Shape::Text => Value::from(text),
            Shape::List(list) => Value::from(list),
            Shape::Urls(list) => serde_json::to_value(urls(list))?,
        };
        out.entry(field.name.as_ref()).or_insert(value);
    }
    Ok(out)
}

/// `{"name", "value"}` of `get --field … --json`.
pub(crate) fn field(name: &str, value: &str) -> anyhow::Result<()> {
    json(&serde_json::json!({ "name": name, "value": value }))
}

/// Item with secrets masked unless `reveal`; empty fields omitted.
pub(crate) fn item(item: &Item, reveal: bool, as_json: bool) -> anyhow::Result<()> {
    let fields = item_fields(item);
    if as_json {
        return json(&Detail {
            id: item.id.to_string(),
            item_type: kind::name(item.kind.item_type()),
            favorite: item.favorite,
            trashed: item.deleted_at.is_some(),
            created_ms: item.created.0,
            modified_ms: item.modified.0,
            deleted_ms: item.deleted_at.map(|t| t.0),
            fields: typed_fields(&fields, reveal)?,
            passkeys: passkeys(item),
        });
    }
    let shown: Vec<(&str, &str)> = fields
        .iter()
        .filter_map(|f| Some((f.name.as_ref(), f.shown(reveal)?)))
        .collect();
    let width = shown
        .iter()
        .map(|f| cell_width(f.0))
        .max()
        .unwrap_or(0)
        .max(4);
    outln!("{:<width$}  {}", "id", item.id)?;
    outln!("{:<width$}  {}", "type", kind::name(item.kind.item_type()))?;
    if item.favorite {
        outln!("{:<width$}  yes", "favorite")?;
    }
    if item.deleted_at.is_some() {
        outln!("{:<width$}  yes", "trashed")?;
    }
    for (name, value) in &shown {
        outln!("{}  {value}", pad(name, width))?;
    }
    for p in passkeys(item) {
        outln!(
            "{:<width$}  {} {} (created {}, used {} times)",
            "passkey",
            p.rp_id,
            p.user_name,
            date(p.created_ms),
            p.sign_count
        )?;
    }
    Ok(())
}

/// RFC 3339 UTC time of Unix milliseconds (the number if out of range).
pub(crate) fn date(ms: i64) -> String {
    jiff::Timestamp::from_millisecond(ms).map_or_else(|_| ms.to_string(), |t| t.to_string())
}

/// RFC 3339 local time to the second (`2026-10-22T11:08:17+02:00`).
pub(crate) fn local_date(ms: i64) -> String {
    jiff::Timestamp::from_millisecond(ms).map_or_else(
        |_| ms.to_string(),
        |t| {
            t.to_zoned(jiff::tz::TimeZone::system())
                .strftime("%Y-%m-%dT%H:%M:%S%:z")
                .to_string()
        },
    )
}

/// Header and rows in columns two spaces apart; the last column is not padded.
pub(crate) fn table(header: &[&str], rows: &[Vec<String>]) -> std::io::Result<()> {
    let mut widths: Vec<usize> = header.iter().map(|h| cell_width(h)).collect();
    for row in rows {
        for (w, cell) in widths.iter_mut().zip(row) {
            *w = (*w).max(cell_width(cell));
        }
    }
    let line = |cells: &mut dyn Iterator<Item = &str>| {
        let mut out = String::new();
        for (i, cell) in cells.enumerate() {
            if i > 0 {
                out.push_str("  ");
            }
            match widths.get(i) {
                Some(w) if i + 1 < widths.len() => out.push_str(&pad(cell, *w)),
                _ => out.push_str(cell),
            }
        }
        outln!("{}", out.trim_end())
    };
    line(&mut header.iter().copied())?;
    for row in rows {
        line(&mut row.iter().map(String::as_str))?;
    }
    Ok(())
}

/// Terminal columns `text` takes (wide CJK and emoji count 2).
pub(crate) fn cell_width(text: &str) -> usize {
    unicode_width::UnicodeWidthStr::width(text)
}

/// `text` padded with spaces to `width` terminal columns.
pub(crate) fn pad(text: &str, width: usize) -> String {
    let mut out = text.to_owned();
    out.extend(std::iter::repeat_n(
        ' ',
        width.saturating_sub(cell_width(text)),
    ));
    out
}
