//! Issue a Direct membership invitation to an unlocked recipient account.

use std::time::Duration;

use anyhow::Context as _;
use rs_pass_vault::{Role, VaultSource};

use crate::session::Context;

pub(super) fn invite(
    ctx: &mut Context,
    role: Role,
    expected_code: Option<&str>,
    serve_secs: u64,
) -> anyhow::Result<()> {
    let mut vault = ctx.unlock_fresh()?;
    vault.check_direct_invitation()?;
    let source = VaultSource::new();
    let node = vault.start_p2p_node(&source)?;
    vault.sync_with_node(&node)?;
    vault.check_direct_invitation()?;
    let offer = node.offer_invitation(vault.id(), Duration::from_mins(5))?;
    let (code, _) = offer.typed().context("invitation has no code")?;
    outln!("{}", offer.text())?;
    eprintln!("one-time invitation code: {code}");
    eprintln!("Share the link and code separately. The recipient uses `vault join --p2p`.");
    let result = (|| {
        let cert = node.wait_invitation::<anyhow::Error>(
            |shown| approve(ctx, shown, expected_code, role),
            |member| {
                let package = vault.issue_direct_invitation(&member, role)?;
                eprintln!("member added; waiting for the recipient to install the vault");
                vault.p2p_prepare()?;
                source.serve(&vault)?;
                Ok(package)
            },
        )?;
        vault.add_paired_device(&cert)?;
        source.serve(&vault)?;
        eprintln!("joined; serving for the recipient's first sync");
        super::serve(
            &mut vault,
            &node,
            &source,
            Duration::from_secs(2),
            Some(Duration::from_secs(serve_secs)),
            &mut [],
        )
    })();
    node.shutdown();
    result
}

fn approve(ctx: &mut Context, shown: &str, expected_code: Option<&str>, role: Role) -> bool {
    eprintln!("code: {shown} (compare with the intended recipient before granting {role:?})");
    let matches = |other: &str| other.chars().filter(char::is_ascii_digit).eq(shown.chars());
    if let Some(expected) = expected_code {
        return matches(expected);
    }
    if ctx.input.is_terminal() {
        ctx.input
            .confirm("Does the intended recipient show this code?")
            .unwrap_or(false)
    } else {
        ctx.input
            .secret("Code shown on the recipient's device")
            .ok()
            .flatten()
            .is_some_and(|other| matches(&other))
    }
}
