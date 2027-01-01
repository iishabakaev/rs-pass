//! An exchange can return a report even when individual destinations or logs failed.
use anyhow::bail;
use rs_pass_diagnostics::Step;
use rs_pass_vault::{SyncMethod, SyncReport, Vault};

pub(super) fn print_report(
    vault: &Vault,
    report: &SyncReport,
    mut out: impl std::io::Write,
) -> std::io::Result<()> {
    writeln!(
        out,
        "pushed {} pulled {} merged {}",
        report.pushed, report.pulled, report.merged
    )?;
    for c in &report.conflicts {
        let title = vault.tier(c.item).map_or("", |row| row.title.as_str());
        let kind = if c.secret { "secret field" } else { "field" };
        // A field clock can refer to an unlisted revision, e.g. after compaction.
        let token = vault.history_with_ids(c.item).ok().and_then(|history| {
            history
                .into_iter()
                .find(|(_, rev)| rev.hlc == c.displaced_hlc && rev.device == c.displaced_device)
                .map(|(token, _)| token)
        });
        let hint = token.map_or_else(
            || format!("see `rs-pass history {}`", c.item),
            |id| format!("other version in history at {id}"),
        );
        writeln!(
            out,
            "conflict {} {title:?}: {kind} edited on two devices; {hint}",
            c.item
        )?;
    }
    warnings(report);
    Ok(())
}

fn warnings(report: &SyncReport) {
    for (method, error) in &report.transport_errors {
        let code = crate::diagnose::warning(Step::Sync, error);
        eprintln!("warning: {method} did not sync: {error} [{code}]");
    }
    for (device, error) in &report.errors {
        let code = crate::diagnose::warning(Step::Sync, error);
        eprintln!("warning: log of device {device} refused: {error} [{code}]");
    }
    if report.refused_frames > 0 {
        eprintln!(
            "warning: {} refused frame(s) were not applied",
            report.refused_frames
        );
    }
    if report.unreachable_peers > 0 {
        eprintln!(
            "warning: {} Direct peer(s) unreachable",
            report.unreachable_peers
        );
    }
    if !report.exchanged {
        eprintln!("warning: no sync destination reached");
    }
}

pub(super) fn incomplete(report: &SyncReport) -> bool {
    !report.exchanged
        || !report.transport_errors.is_empty()
        || !report.errors.is_empty()
        || report.refused_frames != 0
        || report.unreachable_peers != 0
}

pub(in crate::commands) fn first_exchange(
    vault: &Vault,
    report: &SyncReport,
) -> anyhow::Result<()> {
    warnings(report);
    if incomplete(report) {
        bail!(
            "vault {} joined locally with incomplete sync. Keep the file, check the warnings and retry `rs-pass sync` for this vault",
            vault.id()
        );
    }
    Ok(())
}

fn label(method: SyncMethod) -> &'static str {
    if method == SyncMethod::Direct {
        "Direct"
    } else {
        method.name()
    }
}

pub(in crate::commands) fn report_recovery(
    vault: &Vault,
    before: &[SyncMethod],
    result: rs_pass_vault::Result<SyncReport>,
    out: impl std::io::Write,
) -> anyhow::Result<()> {
    let checked = vault.restore_pending();
    let recovering = vault.sync_recovering();
    let partial = match result {
        Ok(report) => {
            print_report(vault, &report, out)?;
            incomplete(&report)
        }
        Err(error) => {
            let code = crate::diagnose::warning(Step::Sync, &error);
            let name = match before {
                [method] => label(*method),
                _ => "vault",
            };
            eprintln!("warning: {name} did not sync: {error} [{code}]");
            true
        }
    };
    let pending = checked?;
    let waiting = recovering? || !pending.is_empty();
    if waiting {
        let methods = pending
            .iter()
            .copied()
            .map(label)
            .collect::<Vec<_>>()
            .join(", ");
        if methods.is_empty() {
            eprintln!("own history check pending");
        } else {
            eprintln!("own history check pending: {methods}");
        }
        if pending.contains(&SyncMethod::Direct) {
            eprintln!("Bring a paired Direct device online to check this device's log.");
        }
    } else if !before.is_empty() {
        eprintln!("own history checked");
    }
    if waiting || partial {
        bail!(
            "sync incomplete. Keep the local file, resolve the warnings and retry `rs-pass sync`"
        );
    }
    eprintln!(
        "sync completed with the available sources. Check the items before discarding any other copy."
    );
    Ok(())
}
