use clap::Subcommand;
use rs_pass_vault::yubikey::Status;

use crate::session::Context;

#[derive(Debug, Subcommand)]
pub(crate) enum HardwareKeyCommand {
    /// Show the local enrollment, without unlocking or contacting a key.
    Status,
    /// Enroll a preconfigured HMAC-SHA1 challenge-response slot.
    Enroll {
        /// Challenge-response slot to enroll.
        #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u8).range(1..=2))]
        slot: u8,
    },
    /// Remove the local enrollment using the ordinary vault credentials.
    Remove,
}

pub(crate) fn run(ctx: &mut Context, command: &HardwareKeyCommand) -> anyhow::Result<()> {
    if ctx.yubikey {
        return Err(super::Usage(
            "--yubikey selects an unlock method, not enrollment management".into(),
        )
        .into());
    }
    let store = ctx.hardware_store()?;
    match command {
        HardwareKeyCommand::Status => match store.status()? {
            Status::Absent => outln!("No YubiKey enrolled.")?,
            Status::Ready(slot) => outln!("YubiKey enrolled (slot {slot}).")?,
            Status::Stale => outln!("YubiKey enrollment needs replacement.")?,
        },
        HardwareKeyCommand::Enroll { slot } => {
            let (password, secret_key, _) = ctx.credentials()?;
            eprintln!("Connect your YubiKey and touch it when it flashes.");
            store.prepare(*slot, &password, &secret_key)?.commit()?;
            outln!("YubiKey enrolled (slot {slot}).")?;
        }
        HardwareKeyCommand::Remove => {
            let (password, secret_key, _) = ctx.credentials()?;
            store.remove(&password, &secret_key)?;
            outln!("YubiKey enrollment removed.")?;
        }
    }
    Ok(())
}
