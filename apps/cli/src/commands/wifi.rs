use std::path::PathBuf;

use anyhow::bail;
use clap::Args;
use rs_pass_model::ItemKind;
use rs_pass_vault::Scope;

use crate::lookup::resolve;
use crate::secret_file;
use crate::session::{Context, agent};

#[derive(Debug, Args)]
pub(crate) struct WifiQrArgs {
    /// Wi-Fi item ID or title.
    item: String,
    /// A new SVG file. Anyone who scans it can read the network credentials.
    file: PathBuf,
}

pub(crate) fn run(ctx: &mut Context, args: &WifiQrArgs) -> anyhow::Result<()> {
    let vault = ctx.unlock()?;
    let item = vault.get(resolve(&vault, &args.item, Scope::Active)?)?;
    if item.deleted_at.is_some() {
        bail!("restore the item from trash before sharing its network");
    }
    let ItemKind::Wifi(wifi) = item.kind else {
        bail!("item is not a Wi-Fi network");
    };
    agent::reveal(item.id, false)?;
    secret_file::create(&args.file, wifi.join_qr_svg()?.as_bytes())
}
