//! Read-only listings of `rs-pass vault`: vaults, members, service accounts, audit; text or
//! JSON (`docs/product/cli.md` § Output).

use std::path::{Path, PathBuf};

use anyhow::Context as _;
use rs_pass_vault::{MemberInfo, Reader, Vault};
use serde::Serialize;

use super::role_name;
use crate::view;

#[derive(Debug, Serialize)]
struct VaultOut {
    id: String,
    name: String,
    path: PathBuf,
    /// The vault `--vault` selects.
    selected: bool,
}

/// Vaults in `dir`; `selected` = the `--vault` path.
pub(super) fn vaults(dir: &Path, selected: &Path, json: bool) -> anyhow::Result<()> {
    let vaults = rs_pass_vault::vaults_in(dir)?;
    if json {
        let out: Vec<VaultOut> = vaults
            .into_iter()
            .map(|v| VaultOut {
                id: v.id.to_string(),
                selected: v.path == selected,
                name: v.name,
                path: v.path,
            })
            .collect();
        return view::json(&out);
    }
    for v in vaults {
        let marker = if v.path == selected { "*" } else { " " };
        outln!("{marker} {}  {}", v.id, v.name)?;
    }
    Ok(())
}

#[derive(Debug, Serialize)]
struct MemberOut {
    role: &'static str,
    safety_number: String,
    removed: bool,
    me: bool,
}

pub(super) fn members(vault: &Vault, json: bool) -> anyhow::Result<()> {
    let members = vault.members()?;
    if json {
        let out: Vec<MemberOut> = members
            .iter()
            .map(|m| MemberOut {
                role: role_name(m.role),
                safety_number: m.key.safety_number(),
                removed: m.removed,
                me: m.me,
            })
            .collect();
        return view::json(&out);
    }
    for m in &members {
        outln!("{}", member_line(m))?;
    }
    Ok(())
}

fn member_line(m: &MemberInfo) -> String {
    let mut line = format!("{:<6}  {}", role_name(m.role), m.key.safety_number());
    if m.removed {
        line.push_str("  removed");
    }
    if m.me {
        line.push_str("  (you)");
    }
    line
}

#[derive(Debug, Serialize)]
struct ServiceOut {
    name: String,
    /// `None`: not in the membership known here.
    role: Option<&'static str>,
    removed: bool,
}

pub(super) fn service_accounts(vault: &Vault, json: bool) -> anyhow::Result<()> {
    let members = vault.members()?;
    let out: Vec<ServiceOut> = vault
        .service_accounts()?
        .into_iter()
        .map(|(user, name)| {
            let member = members.iter().find(|m| m.key.user_id == user);
            ServiceOut {
                name,
                role: member.map(|m| role_name(m.role)),
                removed: member.is_some_and(|m| m.removed),
            }
        })
        .collect();
    if json {
        return view::json(&out);
    }
    for s in out {
        let state = match s.role {
            _ if s.removed => "removed",
            Some(role) => role,
            None => "?",
        };
        outln!("{}  {state}", view::pad(&s.name, 20))?;
    }
    Ok(())
}

/// Who read: `{"kind": "you" | "service" | "member" | "unknown", …}`.
#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
enum ReaderOut {
    You,
    Service { name: String },
    Member { safety_number: String },
    Unknown,
}

impl From<Reader> for ReaderOut {
    fn from(reader: Reader) -> Self {
        match reader {
            Reader::You => Self::You,
            Reader::Service(name) => Self::Service { name },
            Reader::Member(safety_number) => Self::Member { safety_number },
            Reader::Unknown => Self::Unknown,
        }
    }
}

#[derive(Debug, Serialize)]
struct AuditOut {
    at_ms: i64,
    device: String,
    reader: ReaderOut,
    ip: String,
    items: Vec<AuditItem>,
}

#[derive(Debug, Serialize)]
struct AuditItem {
    id: String,
    /// `None`: no longer in this vault.
    title: Option<String>,
}

/// `--since` (date or RFC 3339; default 7 days ago) as Unix milliseconds.
pub(super) fn since_ms(since: Option<&str>) -> anyhow::Result<i64> {
    Ok(match since {
        Some(text) => text
            .parse::<jiff::Timestamp>()
            .or_else(|_| {
                text.parse::<jiff::civil::Date>()
                    .and_then(|d| d.to_zoned(jiff::tz::TimeZone::UTC).map(|z| z.timestamp()))
            })
            .with_context(|| format!("--since {text:?}: date or RFC 3339 time"))?
            .as_millisecond(),
        None => jiff::Timestamp::now().as_millisecond() - 7 * 24 * 3_600_000,
    })
}

/// Server-recorded reads after `after_ms`.
pub(super) fn audit(vault: &Vault, after_ms: i64, limit: u32, json: bool) -> anyhow::Result<()> {
    let records = vault.audit(rs_pass_model::Timestamp(after_ms), limit)?;
    if json {
        let out: Vec<AuditOut> = records
            .into_iter()
            .map(|r| AuditOut {
                at_ms: r.at.0,
                device: r.device.to_string(),
                reader: r.reader.into(),
                ip: r.ip,
                items: r
                    .items
                    .into_iter()
                    .map(|(id, title)| AuditItem {
                        id: id.to_string(),
                        title,
                    })
                    .collect(),
            })
            .collect();
        return view::json(&out);
    }
    for r in records {
        let items: Vec<String> = r
            .items
            .iter()
            .map(|(id, title)| title.clone().unwrap_or_else(|| id.to_string()))
            .collect();
        outln!(
            "{}  {}  {}  {}",
            view::date(r.at.0),
            r.reader,
            r.ip,
            items.join(", ")
        )?;
    }
    Ok(())
}
