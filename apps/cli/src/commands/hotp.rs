use clap::{ArgGroup, Args};
use rs_pass_model::DeviceId;
use rs_pass_vault::{CustomHotpField, Scope};
use secrecy::ExposeSecret;

use super::Usage;
use crate::lookup::resolve;
use crate::session::{Context, agent};

#[derive(Debug, Args)]
#[command(group(ArgGroup::new("action").required(true).args(["consume", "transfer_to", "authority"])))]
pub(crate) struct HotpArgs {
    /// Stored item id, page URL, title or unique search match. URI arguments are refused.
    item: String,
    /// Advance the stored counter and return its code.
    #[arg(long)]
    consume: bool,
    /// Surrender HOTP authority for this item to another device. Sync to deliver it.
    #[arg(long, value_name = "DEVICE_UUID")]
    transfer_to: Option<String>,
    /// Print the device UUID this copy knows can generate HOTP for the item.
    #[arg(long)]
    authority: bool,
    /// Exact, case-sensitive custom OTP label; never falls back to a built-in field.
    #[arg(
        long,
        value_name = "EXACT_LABEL",
        conflicts_with = "custom_field_id",
        requires = "consume"
    )]
    custom_field: Option<String>,
    /// Full stable UUID of a custom OTP field; cannot be combined with --custom-field.
    #[arg(long, value_name = "UUID", requires = "consume")]
    custom_field_id: Option<String>,
    /// JSON `{"code", "counter"}`; counter is a decimal string preserving all 64 bits.
    #[arg(long, requires = "consume")]
    json: bool,
}

pub(crate) fn run(ctx: &mut Context, args: &HotpArgs) -> anyhow::Result<()> {
    let field = args.selected_custom()?;
    let destination = args
        .transfer_to
        .as_deref()
        .map(str::parse::<DeviceId>)
        .transpose()
        .map_err(|_| Usage("--transfer-to requires a full device UUID".into()))?;
    if args
        .item
        .trim()
        .split_once(':')
        .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("otpauth"))
    {
        return Err(Usage(
            "HOTP requires a stored item; add its URI to a built-in or custom OTP field first"
                .into(),
        )
        .into());
    }
    let mut vault = ctx.unlock()?;
    let id = resolve(&vault, &args.item, Scope::Active)?;
    if args.authority {
        outln!("{}", vault.hotp_authority(id)?)?;
        return Ok(());
    }
    if let Some(destination) = destination {
        vault.transfer_hotp(id, destination)?;
        return Ok(());
    }
    if !args.consume {
        return Err(Usage("--consume is required to advance a HOTP counter".into()).into());
    }
    agent::reveal(id, true)?;
    let code = match field {
        Some(field) => vault.consume_custom_hotp(id, field)?,
        None => vault.consume_hotp(id)?,
    };
    vault.record_activity(
        rs_pass_vault::ActivityAction::Read,
        rs_pass_vault::ActivitySource::Cli,
        id,
    );
    if args.json {
        return crate::view::json(&serde_json::json!({
            "code": code.value.expose_secret(),
            "counter": code.counter.to_string(),
        }));
    }
    outln!("{}", code.value.expose_secret())?;
    Ok(())
}

impl HotpArgs {
    fn selected_custom(&self) -> anyhow::Result<Option<CustomHotpField<'_>>> {
        if let Some(id) = &self.custom_field_id {
            let id = id
                .parse()
                .map_err(|_| Usage("--custom-field-id requires a full custom-field UUID".into()))?;
            return Ok(Some(CustomHotpField::Id(id)));
        }
        match self.custom_field.as_deref() {
            Some("") => Err(Usage("--custom-field requires a nonempty exact label".into()).into()),
            Some(label) => Ok(Some(CustomHotpField::Label(label))),
            None => Ok(None),
        }
    }
}
