use clap::Args;
use clap::builder::BoolishValueParser;
use rs_pass_model::Item;
use rs_pass_vault::Scope;

use super::add::{ItemFlags, apply, field_names};
use super::{Usage, now};
use crate::field::{self, item_fields, prompt_label};
use crate::kind;
use crate::lookup::resolve;
use crate::session::Context;

/// Typed at an edit prompt to clear the field.
const CLEAR: &str = "-";

#[derive(Debug, Args)]
pub(crate) struct EditArgs {
    /// Item id, page URL, title or unique search match.
    item: String,
    #[command(flatten)]
    flags: ItemFlags,
    /// Prompt for this secret field (hidden; a stdin line with --password-stdin).
    #[arg(long = "secret", value_name = "FIELD")]
    secrets: Vec<String>,
    /// Mark (`yes`) or unmark (`no`) as favorite; also true/false, on/off, 1/0.
    #[arg(long, value_name = "BOOL", value_parser = BoolishValueParser::new())]
    favorite: Option<bool>,
    /// Logins: keep out of suggestions while the vault is locked (mobile autofill).
    #[arg(long, value_name = "BOOL", value_parser = BoolishValueParser::new())]
    hide_while_locked: Option<bool>,
    /// Remove this custom field (label, case-insensitive); repeatable.
    #[arg(long = "remove-custom", value_name = "LABEL")]
    remove_custom: Vec<String>,
}

impl EditArgs {
    fn has_changes(&self) -> bool {
        let f = &self.flags;
        f.title.is_some()
            || f.username.is_some()
            || !f.urls.is_empty()
            || !f.tags.is_empty()
            || !f.sets.is_empty()
            || !f.files.is_empty()
            || f.otpauth.is_some()
            || f.otpauth_qr.is_some()
            || f.generate
            || !f.customs.is_empty()
            || !self.remove_custom.is_empty()
            || !self.secrets.is_empty()
            || self.favorite.is_some()
            || self.hide_while_locked.is_some()
    }
}

pub(crate) fn run(ctx: &mut Context, args: EditArgs) -> anyhow::Result<()> {
    let prompt_all = !args.has_changes();
    let mut vault = ctx.unlock()?;
    let mut item = vault.get(resolve(&vault, &args.item, Scope::Active)?)?;
    if prompt_all {
        prompt_fields(ctx, &mut item)?;
    } else {
        if let (Some(hide), rs_pass_model::ItemKind::Login(login)) =
            (args.hide_while_locked, &mut item.kind)
        {
            login.hide_while_locked = hide;
        }
        if let Some(favorite) = args.favorite {
            item.favorite = favorite;
        }
        for label in &args.remove_custom {
            field::custom::remove(&mut item, label)?;
        }
        let custom = field::custom::apply(&mut item, &args.flags.customs)?;
        apply(&mut item, args.flags, vault.default_url_rule()?)?;
        // Empty input keeps a stored value, as with `--secret`.
        for label in &custom.prompt {
            if let Some(value) = ctx.input.secret(&prompt_label(label, false))? {
                field::set(&mut item, label, Some(value))?;
            }
        }
        for name in &args.secrets {
            if !field::is_secret(&item, name) {
                return Err(Usage(format!("{name} is not a secret field; use --set")).into());
            }
            if let Some(value) = ctx.input.secret(&prompt_label(name, false))? {
                field::set(&mut item, name, Some(value))?;
            }
        }
    }
    kind::validate(&mut item.kind)?;
    item.modified = now()?;
    let id = item.id;
    vault.put(item)?;
    vault.record_activity(
        rs_pass_vault::ActivityAction::Edited,
        rs_pass_vault::ActivitySource::Cli,
        id,
    );
    Ok(())
}

/// Every field; empty input keeps the current value, `-` clears it.
fn prompt_fields(ctx: &mut Context, item: &mut Item) -> anyhow::Result<()> {
    for (name, secret) in field_names(item) {
        let value = if secret {
            ctx.input
                .secret(&format!("{} (empty keeps)", prompt_label(&name, false)))?
        } else {
            let current = field::find(&item_fields(item), &name)
                .and_then(|f| f.value.as_deref().map(str::to_owned));
            let answer = ctx
                .input
                .text(&prompt_label(&name, false), current.as_deref())?;
            answer.filter(|a| current.as_ref() != Some(a))
        };
        match value.as_deref() {
            None => {}
            Some(CLEAR) => field::set(item, &name, None)?,
            Some(_) => field::set(item, &name, value)?,
        }
    }
    Ok(())
}
