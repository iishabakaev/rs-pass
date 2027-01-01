use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Context as _;
use clap::Args;
use rs_pass_model::SecretText;
use rs_pass_otp::Code;
use rs_pass_vault::Scope;
use secrecy::ExposeSecret;

use crate::kind;
use crate::lookup::resolve;
use crate::session::Context;

#[derive(Debug, Args)]
pub(crate) struct TotpArgs {
    /// Item id, page URL, title or unique search match; or an `otpauth://` URI (no unlock
    /// needed; the seed shows in the process list and shell history), or `-` to type the URI
    /// hidden (the first stdin line with --password-stdin).
    item: String,
    /// Unix time in seconds instead of now.
    #[arg(long, value_name = "UNIX_SECS")]
    at: Option<u64>,
    /// JSON `{"code", "remaining_secs"}` on stdout instead of the code.
    #[arg(long)]
    json: bool,
}

pub(crate) fn run(ctx: &mut Context, args: &TotpArgs) -> anyhow::Result<()> {
    let code = if args.item == "-" {
        let uri = ctx
            .input
            .secret("otpauth URI")?
            .context("otpauth URI is empty")?;
        current_code(&SecretText::from(uri), args.at)?
    } else if args.item.starts_with("otpauth://") {
        current_code(&SecretText::from(args.item.clone()), args.at)?
    } else {
        let vault = ctx.unlock()?;
        let item = vault.get(resolve(&vault, &args.item, Scope::Active)?)?;
        let uri = kind::otpauth(&item.kind).context("item has no TOTP")?;
        crate::session::agent::reveal(item.id, true)?;
        let code = current_code(uri, args.at)?;
        vault.record_activity(
            rs_pass_vault::ActivityAction::Read,
            rs_pass_vault::ActivitySource::Cli,
            item.id,
        );
        code
    };
    if args.json {
        return crate::view::json(&serde_json::json!({
            "code": code.value.expose_secret(),
            "remaining_secs": code.remaining_secs,
        }));
    }
    outln!("{}", code.value.expose_secret())?;
    eprintln!("{}s remaining", code.remaining_secs);
    Ok(())
}

pub(crate) fn current_code(uri: &SecretText, at: Option<u64>) -> anyhow::Result<Code> {
    let secs = match at {
        Some(secs) => secs,
        None => SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
    };
    Ok(rs_pass_otp::code(uri, secs)?)
}
