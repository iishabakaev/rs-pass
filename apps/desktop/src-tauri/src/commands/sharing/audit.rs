//! Access log of a server-synced vault (owners, `docs/product/machine-secrets.md` § Access
//! audit): who read which items when, from which IP; names and titles resolved locally.

use rs_pass_diagnostics::Step;
use rs_pass_model::{Timestamp, VaultId};
use rs_pass_vault::{AuditRecord, Reader};
use serde::Serialize;
use specta::Type;
use tauri::AppHandle;
use tauri_plugin_dialog::DialogExt;

use crate::commands::blocking;
use crate::error::{CommandResult, command, internal};
use crate::item_view::{iso, parse_vault_id};
use crate::state::Session;

/// Server page size limit; the newest rows of the period come first.
const MAX_ROWS: u32 = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum ReaderKind {
    /// This account (any of its devices).
    You,
    /// A service account created on this device; `name` is its name.
    Service,
    /// Another member; `name` is its safety number.
    Member,
    Unknown,
}

#[derive(Debug, Serialize, Type)]
pub struct AuditReader {
    pub kind: ReaderKind,
    pub name: Option<String>,
}

#[derive(Debug, Serialize, Type)]
pub struct AuditItem {
    pub id: String,
    /// `None` once the item is gone from this vault.
    pub title: Option<String>,
}

#[derive(Debug, Serialize, Type)]
pub struct AuditEntry {
    pub at: String,
    /// Reading device, first 8 hex digits of its id.
    pub device: String,
    pub reader: AuditReader,
    pub ip: String,
    pub items: Vec<AuditItem>,
}

/// Reads since `since` (RFC 3339), newest last; at most 1000.
#[tauri::command]
#[specta::specta]
pub async fn vault_audit(
    app: AppHandle,
    vault: String,
    since: String,
) -> CommandResult<Vec<AuditEntry>> {
    command(Step::Vault, async {
        let vault = parse_vault_id(&vault)?;
        let after = parse_since(&since)?;
        blocking(app, move |s| entries(s, vault, after)).await
    })
    .await
}

/// The same rows as CSV (no secrets: names, titles, IPs) to a file the user picks; the file
/// name, or `None` if cancelled.
#[tauri::command]
#[specta::specta]
pub async fn vault_audit_export(
    app: AppHandle,
    vault: String,
    since: String,
) -> CommandResult<Option<String>> {
    command(Step::Vault, async {
        let vault = parse_vault_id(&vault)?;
        let after = parse_since(&since)?;
        let rows = blocking(app.clone(), move |s| entries(s, vault, after)).await?;
        let picked = app
            .dialog()
            .file()
            .set_file_name("rs-pass-access-log.csv")
            .add_filter("CSV", &["csv"])
            .blocking_save_file();
        let Some(path) = picked
            .map(tauri_plugin_dialog::FilePath::into_path)
            .transpose()
            .map_err(|e| internal(&e))?
        else {
            return Ok(None);
        };
        std::fs::write(&path, csv(&rows)).map_err(|e| internal(&e))?;
        Ok(path.file_name().map(|n| n.to_string_lossy().into_owned()))
    })
    .await
}

fn parse_since(text: &str) -> CommandResult<Timestamp> {
    let at: jiff::Timestamp = text
        .parse()
        .map_err(|_| crate::error::ErrorCode::InvalidInput)?;
    Ok(Timestamp(at.as_millisecond()))
}

pub(crate) fn entries(
    s: &Session,
    vault: VaultId,
    after: Timestamp,
) -> CommandResult<Vec<AuditEntry>> {
    let records = s.with_vault_id(vault, |v| Ok(v.audit(after, MAX_ROWS)?))?;
    Ok(records.into_iter().map(entry).collect())
}

fn entry(r: AuditRecord) -> AuditEntry {
    let device = r.device.to_string().chars().take(8).collect();
    AuditEntry {
        at: iso(r.at),
        device,
        reader: reader(r.reader),
        ip: r.ip,
        items: r
            .items
            .into_iter()
            .map(|(id, title)| AuditItem {
                id: id.to_string(),
                title,
            })
            .collect(),
    }
}

fn reader(reader: Reader) -> AuditReader {
    let (kind, name) = match reader {
        Reader::You => (ReaderKind::You, None),
        Reader::Service(name) => (ReaderKind::Service, Some(name)),
        Reader::Member(number) => (ReaderKind::Member, Some(number)),
        Reader::Unknown => (ReaderKind::Unknown, None),
    };
    AuditReader { kind, name }
}

fn csv(rows: &[AuditEntry]) -> String {
    let mut out = String::from("time,reader,device,ip,items\n");
    for r in rows {
        let who = match r.reader.kind {
            ReaderKind::You => "you".to_owned(),
            ReaderKind::Unknown => "unknown member".to_owned(),
            ReaderKind::Service => {
                format!("service account {}", r.reader.name.as_deref().unwrap_or(""))
            }
            ReaderKind::Member => format!("member {}", r.reader.name.as_deref().unwrap_or("")),
        };
        let items: Vec<&str> = r
            .items
            .iter()
            .map(|i| i.title.as_deref().unwrap_or(&i.id))
            .collect();
        let cells = [
            r.at.clone(),
            who,
            r.device.clone(),
            r.ip.clone(),
            items.join("; "),
        ];
        let line: Vec<String> = cells.iter().map(|c| cell(c)).collect();
        out.push_str(&line.join(","));
        out.push('\n');
    }
    out
}

/// RFC 4180 quoting; a leading `= + - @` (formula in spreadsheets: titles come from other
/// members) gets a `'` first.
fn cell(text: &str) -> String {
    let safe = if text.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{text}")
    } else {
        text.to_owned()
    };
    if safe.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", safe.replace('"', "\"\""))
    } else {
        safe
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_quotes_and_defuses_formulas() {
        let row = AuditEntry {
            at: "2026-10-20T10:00:00Z".into(),
            device: "abcd1234".into(),
            reader: reader(Reader::Service("ci, prod".into())),
            ip: "10.0.0.1".into(),
            items: vec![
                AuditItem {
                    id: "i1".into(),
                    title: Some("=HYPERLINK(\"x\")".into()),
                },
                AuditItem {
                    id: "i2".into(),
                    title: None,
                },
            ],
        };
        let text = csv(&[row]);
        assert_eq!(
            text,
            "time,reader,device,ip,items\n2026-10-20T10:00:00Z,\"service account ci, prod\",\
             abcd1234,10.0.0.1,\"'=HYPERLINK(\"\"x\"\"); i2\"\n"
        );
    }

    #[test]
    fn since_takes_rfc3339() {
        assert!(parse_since("2026-10-20T00:00:00Z").is_ok());
        assert!(parse_since("yesterday").is_err());
    }
}
