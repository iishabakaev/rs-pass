//! A vault's sync cycle. Release the account lock while contacting each destination.
use rs_pass_diagnostics::Step;
use rs_pass_model::VaultId;
use rs_pass_vault::{SyncReport, SyncTarget};

use super::{SyncResult, SyncTransportError, direct_exchange, synced};
use crate::error::{CommandResult, ErrorCode};
use crate::state::Session;

pub(super) fn run(s: &Session, vault: VaultId) -> CommandResult<Option<SyncResult>> {
    let generation = s.generation();
    let (targets, direct, recovering) = s.with_vault_id(vault, |v| {
        Ok((
            v.sync_targets()?,
            v.sync_p2p()?.is_some(),
            v.sync_recovering()?,
        ))
    })?;
    if targets.is_empty() && !direct {
        return Ok(None);
    }
    let multiple = targets.len() + usize::from(direct) > 1;
    let mut total = SyncReport::default();
    let mut failures = Vec::new();
    for target in &targets {
        let step = classic(s, vault, target, generation);
        collect(step, target.kind(), multiple, &mut total, &mut failures)?;
    }
    if direct {
        same(s, generation)?;
        collect(
            direct_exchange(s, vault),
            "p2p",
            multiple,
            &mut total,
            &mut failures,
        )?;
    }
    if multiple && (recovering || total.pulled > 0 || total.merged > 0) {
        for target in &targets {
            if !failures.iter().any(|e| e.transport == target.kind()) {
                collect(
                    classic(s, vault, target, generation),
                    target.kind(),
                    true,
                    &mut total,
                    &mut failures,
                )?;
            }
        }
    }
    s.with_vault_id(vault, |v| {
        same(s, generation)?;
        // Purge only after all reachable sources have had their restores merged.
        if !failures.is_empty() {
            total.exchanged = false;
        }
        let mut out = synced(v, &total)?;
        out.transport_errors.extend(failures);
        out.transport_errors
            .extend(
                total
                    .transport_errors
                    .into_iter()
                    .map(|(transport, error)| SyncTransportError {
                        transport: transport.into(),
                        error: crate::error::CommandError::from(error).at(Step::Sync),
                    }),
            );
        Ok(Some(out))
    })
}

fn collect(
    step: CommandResult<SyncReport>,
    kind: &'static str,
    multiple: bool,
    total: &mut SyncReport,
    failures: &mut Vec<SyncTransportError>,
) -> CommandResult<()> {
    match step {
        Ok(report) => total.absorb(report),
        Err(e)
            if !multiple
                || matches!(
                    e.code,
                    ErrorCode::Locked
                        | ErrorCode::DeviceRevoked
                        | ErrorCode::Rekeyed
                        | ErrorCode::NotMember
                ) =>
        {
            return Err(e);
        }
        Err(e) => failures.push(SyncTransportError {
            transport: kind.into(),
            error: e.at(Step::Sync),
        }),
    }
    Ok(())
}

fn same(s: &Session, generation: u64) -> CommandResult<()> {
    if s.generation() != generation {
        return Err(ErrorCode::Locked.into());
    }
    Ok(())
}

fn classic(
    s: &Session,
    vault: VaultId,
    target: &SyncTarget,
    generation: u64,
) -> CommandResult<SyncReport> {
    let mut total = SyncReport::default();
    for _ in 0..2 {
        let join = target.fetch_join()?;
        let round = s.with_vault_id(vault, |v| {
            same(s, generation)?;
            Ok(v.sync_prepare_at(target, join.as_ref())?)
        })?;
        let fetched = round.exchange()?;
        let again = fetched.diverged();
        let step = s.with_vault_id(vault, |v| {
            same(s, generation)?;
            Ok(v.sync_finish(fetched)?)
        })?;
        total.absorb(step);
        if !again {
            break;
        }
    }
    if target.kind() == "server" {
        let escrow = s.with_vault_id(vault, |v| {
            same(s, generation)?;
            Ok(v.prepare_escrow_refresh())
        })?;
        if let Err(error) = escrow.and_then(|refresh| {
            refresh.map_or(Ok(()), rs_pass_vault::sharing::EscrowRefresh::publish)
        }) {
            total.transport_errors.push(("escrow", error));
        }
    }
    Ok(total)
}
