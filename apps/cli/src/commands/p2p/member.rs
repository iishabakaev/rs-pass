//! Pair an already invited member without transferring the offering account's Secret Key.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context as _, ensure};
use rs_pass_vault::{P2pSettings, join_invitation};
use zeroize::Zeroizing;

use crate::session::Context;

pub(crate) fn join_member(
    ctx: &mut Context,
    dir: &Path,
    name: Option<&str>,
) -> anyhow::Result<rs_pass_vault::Vault> {
    let (account, kek, secret_key) = ctx.unlock_account()?;
    let offer = Zeroizing::new(
        ctx.input
            .secret("Member offer or invitation link")?
            .context("offer is empty")?,
    );
    let joining = if offer
        .trim()
        .get(.."rs-pass://invite/".len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("rs-pass://invite/"))
    {
        let code = Zeroizing::new(
            ctx.input
                .secret("One-time invitation code")?
                .context("code is empty")?,
        );
        let joining = join_invitation(
            &offer,
            &code,
            &account.member_key(),
            &P2pSettings::default().node_config(),
        )?;
        let path = rs_pass_vault::vault_path_in(dir, joining.vault());
        ensure!(!path.try_exists()?, "vault already exists");
        super::confirm_join(ctx, &joining)?;
        joining
    } else {
        super::connect(ctx, Some((*offer).clone()), None)?
    };
    let package = joining.wait_package(Duration::from_secs(600))?;
    let settings = P2pSettings {
        relay: joining.offerer().relay.clone(),
        mdns: false,
    };
    let path = rs_pass_vault::vault_path_in(dir, joining.vault());
    let mut vault = account.join_p2p_member(
        &kek,
        &package,
        joining.vault(),
        joining.offerer().clone(),
        &path,
        &settings,
    )?;
    if let Some(name) = name {
        vault.set_name(name)?;
    }
    ctx.remember_key(vault.id(), &secret_key);
    eprintln!(
        "local vault {} created; if the first sync fails, retry `rs-pass --vault {} sync`, not pairing",
        vault.id(),
        vault.id()
    );
    super::finish_join(&mut vault, joining)?;
    Ok(vault)
}
