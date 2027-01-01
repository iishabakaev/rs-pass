//! Own-account Direct pairing across the selected vault and its eligible siblings.

use std::sync::Arc;

use rs_pass_crypto::{Kek, SecretKey};
use rs_pass_vault::{AccountPairing, Node, PairedCertificate, PairingVault, Vault, VaultSource};
use zeroize::Zeroizing;

use crate::session::{Context, NO_HOME};
use anyhow::Context as _;

pub(super) struct Endpoint {
    vault: Vault,
    node: Node,
    source: Arc<VaultSource>,
}

impl Endpoint {
    pub(super) fn eligible(&self) -> bool {
        self.vault.eligible_for_device_pairing().unwrap_or(false)
    }

    pub(super) fn refresh(&mut self) -> anyhow::Result<()> {
        let report = self.vault.sync_with_node(&self.node)?;
        super::synced(&mut self.vault, &report)?;
        self.source.serve(&self.vault)?;
        Ok(())
    }
}

pub(super) fn siblings(ctx: &Context, first: &Vault, kek: &Kek) -> anyhow::Result<Vec<Endpoint>> {
    let dir = rs_pass_vault::default_data_dir().context(NO_HOME)?;
    let paths = rs_pass_vault::account_vaults(&dir, first, &ctx.path)?;
    let mut nodes = Vec::new();
    for path in paths.into_iter().filter(|p| p != &ctx.path) {
        let mut vault = ctx.open_guarded(&path, kek)?;
        if vault.id() == first.id() || !vault.eligible_for_device_pairing()? {
            continue;
        }
        let source = VaultSource::new();
        let node = vault.start_p2p_node(&source)?;
        vault.sync_with_node(&node)?;
        source.serve(&vault)?;
        nodes.push(Endpoint {
            vault,
            node,
            source,
        });
    }
    Ok(nodes)
}

pub(super) fn package(
    first: &Vault,
    secret_key: &SecretKey,
    nodes: &[Endpoint],
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let extra = nodes
        .iter()
        .map(|e| PairingVault::for_endpoint(&e.vault, e.node.addr()))
        .collect::<rs_pass_vault::Result<Vec<_>>>()?;
    Ok(AccountPairing::encode(
        first.id(),
        first.pairing_package(secret_key)?,
        &extra,
    )?)
}

pub(super) fn admit(
    first: &mut Vault,
    nodes: &mut [Endpoint],
    receipt: Vec<u8>,
) -> anyhow::Result<()> {
    let ids: Vec<_> = nodes.iter().map(|e| e.vault.id()).collect();
    for certificate in PairedCertificate::decode(first.id(), &ids, receipt)? {
        if certificate.id == first.id() {
            first.add_paired_device(&certificate.cert)?;
        } else {
            let e = nodes
                .iter_mut()
                .find(|e| e.vault.id() == certificate.id)
                .context("unexpected vault")?;
            e.vault.add_paired_device(&certificate.cert)?;
            e.source.serve(&e.vault)?;
        }
    }
    Ok(())
}

pub(super) fn install(
    ctx: &Context,
    first: &Vault,
    extra: &[PairingVault],
    key: &SecretKey,
) -> (Vec<Vault>, usize) {
    if extra.is_empty() {
        return (Vec::new(), 0);
    }
    let destinations = rs_pass_vault::default_data_dir()
        .context(NO_HOME)
        .and_then(|dir| {
            let existing = rs_pass_vault::vaults_in(&dir)?;
            Ok((dir, existing))
        });
    let (dir, existing) = match destinations {
        Ok(value) => value,
        Err(e) => {
            for entry in extra {
                eprintln!("could not join {}: {e}", entry.id());
            }
            return (Vec::new(), extra.len());
        }
    };
    let mut vaults = Vec::new();
    let mut failed = 0;
    for entry in extra {
        let mut matches = existing.iter().filter(|f| f.id == entry.id());
        let path = matches.next().map_or_else(
            || rs_pass_vault::vault_path_in(&dir, entry.id()),
            |f| f.path.clone(),
        );
        let installed = if matches.next().is_some() {
            Err(anyhow::anyhow!("several local files have this vault ID"))
        } else {
            install_one(ctx, first, entry, &path)
        };
        match installed {
            Ok(vault) => {
                ctx.remember_key(vault.id(), key);
                vaults.push(vault);
            }
            Err(e) => {
                failed += 1;
                eprintln!("could not join {}: {e}", entry.id());
            }
        }
    }
    (vaults, failed)
}

fn install_one(
    ctx: &Context,
    first: &Vault,
    entry: &PairingVault,
    path: &std::path::Path,
) -> anyhow::Result<Vault> {
    if path.try_exists()? {
        anyhow::ensure!(
            Vault::peek_id(path)? == entry.id(),
            "destination contains another vault"
        );
        let mut vault = ctx.open_guarded(path, first.kek())?;
        entry.reconnect(&mut vault)?;
        Ok(vault)
    } else {
        Ok(entry.install(first, path)?)
    }
}

pub(super) fn receipt(
    first: &Vault,
    extra: &[Vault],
    group: bool,
) -> rs_pass_vault::Result<Vec<u8>> {
    let certificates = std::iter::once(first)
        .chain(extra)
        .map(PairedCertificate::of)
        .collect::<rs_pass_vault::Result<_>>()?;
    PairedCertificate::encode(certificates, group)
}
