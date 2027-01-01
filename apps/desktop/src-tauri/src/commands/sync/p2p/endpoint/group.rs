//! The vaults authorized by one own-device pairing.

use std::path::Path;

use rs_pass_diagnostics::Step;
use rs_pass_model::VaultId;
use rs_pass_vault::{PairedCertificate, PairingVault, Vault, vault_path_in};

use crate::commands::sharing::VaultsJoined;
use crate::commands::sync::all::SyncVaultError;
use crate::commands::vaults::summary;
use crate::error::CommandResult;
use crate::p2p::Served;
use crate::state::{Account, Session};

pub(super) fn refresh(s: &Session, id: VaultId) -> CommandResult<()> {
    let round = s.sync.round(id);
    let _round = crate::sync::guard(&round);
    crate::commands::sync::p2p_round(s, id)?;
    Ok(())
}

pub(super) fn siblings(s: &Session, first: VaultId) -> CommandResult<Vec<(VaultId, Served)>> {
    let ids = s.with_account(|account| {
        let mut ids = Vec::new();
        for v in account.vaults() {
            if v.id() != first && v.eligible_for_device_pairing()? {
                ids.push(v.id());
            }
        }
        Ok(ids)
    })?;
    let mut nodes = Vec::new();
    for id in ids {
        let served = s.p2p.served(s, id)?;
        refresh(s, id)?;
        nodes.push((id, served));
    }
    Ok(nodes)
}

pub(super) fn snapshots(
    s: &Session,
    nodes: &[(VaultId, Served)],
) -> CommandResult<Vec<PairingVault>> {
    s.with_account(|a| {
        nodes
            .iter()
            .map(|(id, served)| {
                let v = a.vault(*id).ok_or(crate::error::ErrorCode::NotFound)?;
                Ok(PairingVault::for_endpoint(v, served.node.addr())?)
            })
            .collect()
    })
}

/// Successful installs can be acknowledged even if another vault cannot be written.
/// Existing Direct vaults keep their certificate when retrying an interrupted join.
pub(super) fn install(
    account: &mut Account,
    dir: &Path,
    primary: VaultId,
    present: bool,
    extra: &[PairingVault],
) -> CommandResult<(VaultsJoined, Vec<u8>)> {
    let personal = primary == account.personal_id();
    let first = account
        .vault(primary)
        .ok_or(crate::error::ErrorCode::NotFound)?;
    let mut certs = vec![PairedCertificate::of(first)?];
    let mut report = VaultsJoined::default();
    if present {
        report.present = 1;
    } else {
        report.joined.push(summary(first, personal)?);
    }
    for entry in extra {
        match install_one(account, dir, entry, &mut report) {
            Ok(cert) => certs.push(cert),
            Err(error) => report
                .failed
                .push(SyncVaultError::new(entry.id(), error.at(Step::Vault))),
        }
    }
    Ok((report, PairedCertificate::encode(certs, !extra.is_empty())?))
}

fn install_one(
    account: &mut Account,
    dir: &Path,
    entry: &PairingVault,
    report: &mut VaultsJoined,
) -> CommandResult<PairedCertificate> {
    if let Some(v) = account.vault(entry.id()) {
        entry.reconnect(v)?;
        let cert = PairedCertificate::of(v)?;
        report.present += 1;
        return Ok(cert);
    }
    let path = vault_path_in(dir, entry.id());
    let vault: Vault = entry.install(account.anchor(), &path)?;
    let cert = PairedCertificate::of(&vault)?;
    report.joined.push(summary(&vault, false)?);
    account.add(vault);
    Ok(cert)
}
