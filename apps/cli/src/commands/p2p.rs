//! `rs-pass sync p2p`: serve and sync with other devices directly, pair new devices
//! (`docs/tech/sync.md` § P2P transport).

use std::time::Duration;

use anyhow::{Context as _, bail};
use clap::Subcommand;
use rs_pass_vault::{P2pSettings, PeerAddr, Vault, VaultSource, join_offer};
use zeroize::Zeroizing;

use super::sync::synced;
use crate::session::Context;

mod group;
mod invitation;
mod member;
pub(super) use member::join_member;

#[derive(Subcommand)]
pub(crate) enum P2pCommand {
    /// Serve this vault to its other devices and sync with them, until interrupted.
    Listen {
        /// Seconds between sync rounds.
        #[arg(long, default_value_t = 30)]
        every: u64,
    },
    /// Let a new device join: prints a one-time offer (secret: share only with that
    /// device), then asks to compare the code both screens show.
    Pair {
        /// Offer only the signed join file to an already invited member; no Secret Key.
        #[arg(long)]
        member: bool,
        /// Include every directly syncing vault this account created.
        #[arg(long, conflicts_with = "member")]
        all: bool,
        /// Show a short, one-use code for the joining device to type.
        #[arg(long)]
        typed: bool,
        /// Print the public peer contact on stderr for pairing without local discovery.
        #[arg(long, requires = "typed")]
        show_contact: bool,
        /// Approve without asking if the joiner shows this separate confirmation code (scripts).
        #[arg(long)]
        code: Option<String>,
        /// Minutes the offer stays valid.
        #[arg(long, default_value_t = 5)]
        minutes: u64,
        /// Seconds to keep serving after the pairing, for the new device's first sync.
        #[arg(long, default_value_t = 120)]
        serve: u64,
    },
    /// Invite a new account to this Direct vault using a link and separate one-time code.
    Invite {
        /// Role to grant after both people compare the confirmation code.
        #[arg(long, value_enum, default_value = "editor")]
        role: super::vault::RoleArg,
        /// Approve only if the joiner shows this separate confirmation code (scripts).
        #[arg(long)]
        code: Option<String>,
        /// Seconds to serve after the join, for the new device's first sync.
        #[arg(long, default_value_t = 120)]
        serve: u64,
    },
    /// Set up this device from another device's offer: new vault at --vault.
    Join {
        /// Omit or `-`: asked hidden (next stdin line with --password-stdin). As an
        /// argument it shows in the process list and shell history.
        offer: Option<String>,
        /// Public rspeer1 contact of the offering device, when using a typed code without LAN discovery.
        #[arg(long)]
        peer: Option<String>,
    },
    /// Address book of this vault's peers.
    Peers,
    /// Add a peer: endpoint id (hex, `sync p2p id` on that device) and `ip:port` addresses.
    AddPeer {
        /// Endpoint id (hex).
        id: String,
        /// `ip:port` addresses.
        addrs: Vec<String>,
    },
    /// This device's endpoint id.
    Id,
}

impl std::fmt::Debug for P2pCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("P2pCommand(..)")
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

fn parse_id(text: &str) -> anyhow::Result<[u8; 32]> {
    let text = text.trim();
    if text.len() != 64 {
        bail!("endpoint id: 64 hex characters");
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        let pair = text.get(i * 2..i * 2 + 2).context("endpoint id")?;
        *b = u8::from_str_radix(pair, 16).context("endpoint id: hex")?;
    }
    Ok(out)
}

pub(crate) fn run(ctx: &mut Context, command: P2pCommand) -> anyhow::Result<()> {
    match command {
        P2pCommand::Listen { every } => {
            let mut vault = ctx.unlock()?;
            let source = VaultSource::new();
            let node = vault.start_p2p_node(&source)?;
            serve(
                &mut vault,
                &node,
                &source,
                Duration::from_secs(every),
                None,
                &mut [],
            )
        }
        P2pCommand::Pair {
            member,
            all,
            typed,
            show_contact,
            code,
            minutes,
            serve,
        } => pair(
            ctx,
            OfferOptions {
                member,
                all,
                display: if typed {
                    OfferDisplay::Typed { show_contact }
                } else {
                    OfferDisplay::Qr
                },
                code: code.as_deref(),
                minutes,
                serve_secs: serve,
            },
        ),
        P2pCommand::Invite { role, code, serve } => {
            invitation::invite(ctx, role.into(), code.as_deref(), serve)
        }
        P2pCommand::Join { offer, peer } => join(ctx, offer, peer.as_deref()),
        P2pCommand::Peers => {
            for p in ctx.unlock()?.p2p_peers()? {
                outln!("{}  {}", hex(&p.id), p.addrs.join(" "))?;
            }
            Ok(())
        }
        P2pCommand::AddPeer { id, addrs } => {
            let peer = PeerAddr {
                id: parse_id(&id)?,
                addrs,
                relay: None,
            };
            Ok(ctx.unlock()?.add_p2p_peer(peer)?)
        }
        P2pCommand::Id => {
            outln!("{}", hex(&ctx.unlock()?.p2p_id()))?;
            Ok(())
        }
    }
}

/// Sync every `every` until interrupted, or for `limit`.
fn serve(
    vault: &mut Vault,
    node: &rs_pass_vault::Node,
    source: &VaultSource,
    every: Duration,
    limit: Option<Duration>,
    additional: &mut [group::Endpoint],
) -> anyhow::Result<()> {
    let addr = node.addr();
    eprintln!("serving as {} on {}", hex(&addr.id), addr.addrs.join(" "));
    serve_rounds(every, limit, || {
        match vault.sync_now_with_node(node) {
            Ok(report) => {
                synced(vault, &report)?;
                source.serve(vault)?;
            }
            Err(e) => eprintln!("warning: sync: {e}"),
        }
        for endpoint in &mut *additional {
            if let Err(e) = endpoint.refresh() {
                eprintln!("warning: sync: {e}");
            }
        }
        Ok(())
    })
}

fn serve_rounds(
    every: Duration,
    limit: Option<Duration>,
    mut round: impl FnMut() -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let started = std::time::Instant::now();
    loop {
        round()?;
        if let Some(limit) = limit {
            let remaining = limit.saturating_sub(started.elapsed());
            if remaining <= every {
                // The endpoint must still accept pulls between the last round and the deadline.
                std::thread::sleep(remaining);
                return Ok(());
            }
        }
        std::thread::sleep(every);
    }
}

enum OfferDisplay {
    Qr,
    Typed { show_contact: bool },
}

struct OfferOptions<'a> {
    member: bool,
    all: bool,
    display: OfferDisplay,
    code: Option<&'a str>,
    minutes: u64,
    serve_secs: u64,
}

fn pair(ctx: &mut Context, options: OfferOptions<'_>) -> anyhow::Result<()> {
    let OfferOptions {
        member,
        all,
        display,
        code,
        minutes,
        serve_secs,
    } = options;
    let (mut vault, kek, secret_key) = ctx.unlock_account()?;
    if vault.sync_p2p()?.is_none() {
        bail!("vault does not sync P2P; run `rs-pass sync attach --p2p` first");
    }
    if all && !vault.eligible_for_device_pairing()? {
        bail!("choose a Direct vault created by this account");
    }
    let source = VaultSource::new();
    let node = vault.start_p2p_node(&source)?;
    vault.sync_with_node(&node)?;
    let mut extra = if all {
        group::siblings(ctx, &vault, &kek)?
    } else {
        Vec::new()
    };
    let package = if member {
        vault.member_pairing_package()?
    } else {
        group::package(&vault, &secret_key, &extra)?
    };
    let ttl = Duration::from_secs(
        minutes
            .checked_mul(60)
            .context("offer duration is too long")?,
    );
    let offer = match display {
        OfferDisplay::Typed { .. } => node.offer_with_code(vault.id(), package, ttl)?,
        OfferDisplay::Qr => node.offer(vault.id(), package, ttl)?,
    };
    match offer.typed() {
        Some((entry, contact)) => {
            outln!("{entry}")?;
            if matches!(display, OfferDisplay::Typed { show_contact: true }) {
                eprintln!("public peer contact: {contact}");
            }
        }
        None => outln!("{}", offer.text())?,
    }
    if member {
        eprintln!(
            "On the invited member's device: rs-pass --vault <account vault> vault join --p2p, \
             then paste the offer. No Secret Key is transferred. Keep the offer secret."
        );
    } else {
        eprintln!(
            "On the new device: rs-pass --vault <file> sync p2p join, then paste the offer. Keep the \
             offer secret."
        );
    }
    if all {
        eprintln!(
            "Approve access to {} Direct vault(s) and your account Secret Key.",
            1 + extra.len()
        );
    }
    let digits = |s: &str| s.chars().filter(char::is_ascii_digit).collect::<String>();
    let input = &mut ctx.input;
    let (_, cert) = node.wait_pairing(|shown| {
        eprintln!("code: {shown}");
        let approved = match code {
            Some(c) => digits(c) == shown,
            None if input.is_terminal() => input
                .confirm("Does the new device show the same code?")
                .unwrap_or(false),
            // --password-stdin: the code the new device shows, as the next line.
            None => input
                .secret("Code shown on the new device")
                .ok()
                .flatten()
                .is_some_and(|line| digits(&line) == shown),
        };
        approved
            && (!all
                || (vault.eligible_for_device_pairing().unwrap_or(false)
                    && extra.iter().all(group::Endpoint::eligible)))
    })?;
    group::admit(&mut vault, &mut extra, cert)?;
    source.serve(&vault)?;
    eprintln!("paired; serving for the new device's first sync");
    let result = serve(
        &mut vault,
        &node,
        &source,
        Duration::from_secs(2),
        Some(Duration::from_secs(serve_secs)),
        &mut extra,
    );
    node.shutdown();
    result
}

fn join(ctx: &mut Context, offer: Option<String>, peer: Option<&str>) -> anyhow::Result<()> {
    let joining = connect(ctx, offer, peer)?;
    let package = joining.wait_package(Duration::from_secs(600))?;
    let bundle = rs_pass_vault::AccountPairing::decode(joining.vault(), &package)?;
    let group = !bundle.additional.is_empty();
    let (mut vault, secret_key) = if ctx.path.try_exists()? {
        anyhow::ensure!(
            group && Vault::peek_id(&ctx.path)? == joining.vault(),
            "vault already exists: {}",
            ctx.path.display()
        );
        let (mut vault, _, secret_key) = ctx.unlock_account()?;
        vault.reconnect_p2p(bundle.primary, joining.offerer().clone())?;
        (vault, secret_key)
    } else {
        let password = ctx.password("Master password")?;
        let settings = P2pSettings {
            relay: joining.offerer().relay.clone(),
            mdns: false,
        };
        Vault::join_p2p(
            bundle.primary,
            joining.vault(),
            joining.offerer().clone(),
            &ctx.path,
            &password,
            &settings,
        )?
    };
    ctx.remember_key(vault.id(), &secret_key);
    let (mut extra, mut failed) = group::install(ctx, &vault, &bundle.additional, &secret_key);
    joining.send_cert(group::receipt(&vault, &extra, group)?)?;
    for joined in std::iter::once(&mut vault).chain(&mut extra) {
        match first_sync(joined) {
            Ok(()) => eprintln!("joined vault {}", joined.id()),
            Err(e) => {
                failed += 1;
                eprintln!("first sync failed for {}: {e}", joined.id());
            }
        }
    }
    anyhow::ensure!(failed == 0, "{failed} vault(s) need another join or sync");
    Ok(())
}

fn connect(
    ctx: &mut Context,
    offer: Option<String>,
    peer: Option<&str>,
) -> anyhow::Result<rs_pass_vault::Joining> {
    let mut offer = match offer.filter(|o| o != "-") {
        Some(offer) => Zeroizing::new(offer),
        None => Zeroizing::new(
            ctx.input
                .secret("Pairing code or offer")?
                .context("offer is empty")?,
        ),
    };
    if let Some(peer) = peer {
        offer.push('@');
        offer.push_str(peer.trim());
    }
    let joining = join_offer(offer.trim(), &P2pSettings::default().node_config())?;
    drop(offer);
    confirm_join(ctx, &joining)?;
    Ok(joining)
}

fn confirm_join(ctx: &mut Context, joining: &rs_pass_vault::Joining) -> anyhow::Result<()> {
    let code = joining.code();
    eprintln!("code: {code} (compare with the other device)");
    let same = if ctx.input.is_terminal() {
        ctx.input
            .confirm("Does the other device show the same code?")?
    } else {
        // --password-stdin: the code the other device shows, as the next line.
        let digits = |s: &str| s.chars().filter(char::is_ascii_digit).collect::<String>();
        ctx.input
            .secret("Code shown on the other device")?
            .is_some_and(|line| digits(&line) == code)
    };
    if !same {
        bail!("codes differ; nothing was transferred. Start a new offer.");
    }
    joining.confirm()?;
    Ok(())
}

fn finish_join(vault: &mut Vault, joining: rs_pass_vault::Joining) -> anyhow::Result<()> {
    // No endpoint address goes back: this process exits after the first sync, and `sync p2p
    // listen` binds anew; the other device learns where it is when it dials in.
    joining.send_cert(vault.own_cert_cbor()?)?;
    first_sync(vault)
}

fn first_sync(vault: &mut Vault) -> anyhow::Result<()> {
    // The other device admits this one right after the certificate; retry briefly.
    let mut report = vault.sync_now()?;
    for _ in 0..10 {
        if report.unreachable_peers == 0 {
            break;
        }
        std::thread::sleep(Duration::from_secs(1));
        report = vault.sync_now()?;
    }
    synced(vault, &report)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_second_serve_window_outlives_the_last_sync_round() -> anyhow::Result<()> {
        let window = Duration::from_secs(1);
        let started = std::time::Instant::now();
        let mut rounds = 0;
        serve_rounds(Duration::from_secs(2), Some(window), || {
            rounds += 1;
            Ok(())
        })?;
        assert_eq!(rounds, 1);
        assert!(started.elapsed() >= window);
        Ok(())
    }
}
