use anyhow::Context as _;
use clap::Args;
use rs_pass_model::Item;
use rs_pass_vault::{ActivityAction, ActivitySource, Scope};
use secrecy::{ExposeSecret, SecretString};

use super::settings::clipboard_clear;
use super::totp::current_code;
use crate::clipboard;
use crate::field::{self, item_fields};
use crate::kind;
use crate::lookup::resolve;
use crate::session::{Context, agent};
use crate::view;

#[derive(Debug, Args)]
pub(crate) struct GetArgs {
    /// Item id, page URL, title or unique search match.
    item: String,
    /// Print only this field, unmasked (`totp` = current code).
    #[arg(long)]
    field: Option<String>,
    /// Copy the field (default `password`) to the clipboard instead of printing it.
    #[arg(long)]
    copy: bool,
    /// Show secret values.
    #[arg(long, conflicts_with = "field")]
    reveal: bool,
    /// JSON (`docs/product/cli.md` § Output); with --field: `{"name", "value"}`.
    #[arg(long, conflicts_with = "copy")]
    json: bool,
}

pub(crate) fn run(ctx: &mut Context, args: &GetArgs) -> anyhow::Result<()> {
    let vault = ctx.unlock()?;
    let item = vault.get(resolve(&vault, &args.item, Scope::Active)?)?;
    let name = match (&args.field, args.copy) {
        (Some(name), _) => name.as_str(),
        (None, true) => "password",
        (None, false) => {
            if args.reveal {
                agent::reveal(item.id, false)?;
                vault.record_activity(ActivityAction::Read, ActivitySource::Cli, item.id);
            }
            return view::item(&item, args.reveal, args.json);
        }
    };
    let value = field_value(&item, name)?;
    if args.copy {
        clipboard::copy(value.expose_secret(), clipboard_clear(&vault)?)?;
        vault.record_activity(ActivityAction::Copied, ActivitySource::Cli, item.id);
        return Ok(());
    }
    vault.record_activity(ActivityAction::Read, ActivitySource::Cli, item.id);
    if args.json {
        return view::field(name, value.expose_secret());
    }
    outln!("{}", value.expose_secret())?;
    Ok(())
}

/// Value of one field; a secret one counts toward the unlock session's limits.
pub(crate) fn field_value(item: &Item, name: &str) -> anyhow::Result<SecretString> {
    if field::normalize(name) == "totp" {
        let uri = kind::otpauth(&item.kind).context("item has no TOTP")?;
        agent::reveal(item.id, true)?;
        return Ok(current_code(uri, None)?.value);
    }
    let fields = item_fields(item);
    let found = field::find(&fields, name).with_context(|| {
        let names: Vec<&str> = fields.iter().map(|f| f.name.as_ref()).collect();
        format!("no field {name:?}; fields: {}", names.join(", "))
    })?;
    let value = found
        .value
        .as_deref()
        .with_context(|| format!("{name} is empty"))?;
    if found.secret {
        agent::reveal(item.id, false)?;
    }
    Ok(SecretString::from(value.to_owned()))
}
