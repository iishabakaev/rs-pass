//! `rs-pass health`: the desktop's health report over the `--vault` vault
//! (`docs/product/health.md`). Findings name items; secrets never reach the output.

use std::collections::HashMap;

use clap::Args;
use rs_pass_health::{HibpClient, Options, Report};
use rs_pass_model::{Item, ItemId, ItemKind};
use rs_pass_vault::Scope;
use serde::Serialize;

use super::now;
use crate::session::Context;
use crate::view;

#[derive(Debug, Args)]
pub(crate) struct HealthArgs {
    /// Also check passwords against Have I Been Pwned (only the first 5 hex characters of
    /// each SHA-1 leave the device); fails as a whole when the service is unreachable.
    #[arg(long)]
    hibp: bool,
    /// Print `[{kind, id, title, detail}]`.
    #[arg(long)]
    json: bool,
}

/// One finding; `kind` as the desktop names it.
#[derive(Debug, Serialize)]
struct Row {
    kind: &'static str,
    id: String,
    title: String,
    detail: Option<String>,
}

pub(crate) fn run(ctx: &mut Context, args: &HealthArgs) -> anyhow::Result<()> {
    let vault = ctx.unlock()?;
    let items = vault.items(Scope::Active)?;
    let report = rs_pass_health::analyze(&items, &Options::new(now()?))?;
    let breached = if args.hibp {
        rs_pass_health::check_breaches(&items, &HibpClient::new()?)?
    } else {
        Vec::new()
    };
    let by_id: HashMap<ItemId, &Item> = items.iter().map(|i| (i.id, i)).collect();
    let mut rows = Findings {
        items: &by_id,
        rows: Vec::new(),
    };
    rows.report(&report);
    for b in &breached {
        let times = b.count;
        rows.push(
            "breached",
            b.item,
            Some(format!("seen {times} times in breaches")),
        );
    }
    if args.json {
        return view::json(&rows.rows);
    }
    if rows.rows.is_empty() {
        eprintln!("No findings.");
        return Ok(());
    }
    let cells: Vec<Vec<String>> = rows
        .rows
        .into_iter()
        .map(|r| vec![r.kind.to_owned(), r.title, r.detail.unwrap_or_default()])
        .collect();
    view::table(&["KIND", "ITEM", "DETAIL"], &cells)?;
    Ok(())
}

struct Findings<'a> {
    items: &'a HashMap<ItemId, &'a Item>,
    rows: Vec<Row>,
}

impl Findings<'_> {
    fn push(&mut self, kind: &'static str, id: ItemId, detail: Option<String>) {
        self.rows.push(Row {
            kind,
            id: id.to_string(),
            title: self.title(id).to_owned(),
            detail,
        });
    }

    fn title(&self, id: ItemId) -> &str {
        self.items.get(&id).map_or("", |i| i.title.as_str())
    }

    fn report(&mut self, report: &Report) {
        for w in &report.weak {
            self.push("weak", w.item, Some(format!("strength {}/4", w.score)));
        }
        for group in &report.reused {
            for id in group {
                let others: Vec<&str> = group
                    .iter()
                    .filter(|o| *o != id)
                    .map(|o| self.title(*o))
                    .collect();
                let detail = format!("same password as {}", others.join(", "));
                self.push("reused", *id, Some(detail));
            }
        }
        for o in &report.old {
            let detail = format!("unchanged for {} days", o.age_days);
            self.push("old", o.item, Some(detail));
        }
        for id in &report.missing_2fa {
            let detail = "site offers one-time codes".to_owned();
            self.push("missing_two_factor", *id, Some(detail));
        }
        for id in &report.passkey_upgrades {
            self.push(
                "passkey_upgrade",
                *id,
                Some("add a passkey in the site's account settings".to_owned()),
            );
        }
        for id in &report.insecure_urls {
            let url = self.http_url(*id);
            self.push("insecure_url", *id, url);
        }
        for id in &report.expired_cards {
            let detail = self.expiry(*id).map(|e| format!("expired {e}"));
            self.push("card_expired", *id, detail);
        }
        for id in &report.expiring_cards {
            let detail = self.expiry(*id).map(|e| format!("expires {e}"));
            self.push("card_expiring", *id, detail);
        }
    }

    fn http_url(&self, id: ItemId) -> Option<String> {
        let ItemKind::Login(login) = &self.items.get(&id)?.kind else {
            return None;
        };
        login
            .urls
            .iter()
            .find(|u| u.url.trim().to_ascii_lowercase().starts_with("http://"))
            .map(|u| u.url.clone())
    }

    fn expiry(&self, id: ItemId) -> Option<String> {
        match &self.items.get(&id)?.kind {
            ItemKind::Card(card) => card.expiry.clone(),
            _ => None,
        }
    }
}
