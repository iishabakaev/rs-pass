//! `rs-pass debug report` (`docs/product/diagnostics.md` § Report).

use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::Context as _;
use clap::{Args, Subcommand, ValueEnum};
use rs_pass_diagnostics::{Report, Step};
use rs_pass_vault::{Scope, Vault};

use crate::session::{Context, NO_HOME};

#[derive(Debug, Subcommand)]
pub(crate) enum DebugCommand {
    /// Print the diagnostic report for a bug report: versions, platform, settings, counts and
    /// the app's log files; no secrets, names, item contents or paths.
    Report(ReportArgs),
}

#[derive(Debug, Args)]
pub(crate) struct ReportArgs {
    /// Also save it to this new file (mode 0600), e.g. to attach to an issue.
    #[arg(long, short)]
    output: Option<PathBuf>,
    /// Output file format. ZIP contains only report.txt; stdout stays text. Review before sending.
    #[arg(long, value_enum, default_value_t = ReportFormat::Text, requires = "output")]
    format: ReportFormat,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ReportFormat {
    Text,
    Zip,
}

pub(crate) fn run(ctx: &mut Context, command: &DebugCommand) -> anyhow::Result<()> {
    let DebugCommand::Report(args) = command;
    let data_dir = rs_pass_vault::default_data_dir().context(NO_HOME)?;
    let mut report = Report {
        app: format!("rs-pass CLI {}", env!("CARGO_PKG_VERSION")),
        features: vec![
            (
                "data dir override".into(),
                yes(std::env::var_os("RS_PASS_DATA_DIR").is_some()),
            ),
            (
                "unlock session".into(),
                yes(std::env::var_os("RS_PASS_SESSION").is_some()),
            ),
        ],
        vaults: rs_pass_vault::vaults_in(&data_dir).map_or(0, |files| files.len()),
        items: Err(String::new()),
    };
    // Counts need the vault open; a report about a failing unlock still prints the rest.
    report.items = if ctx.path.exists() {
        match ctx.unlock() {
            Ok(vault) => {
                report.features.push(("sync".into(), sync_kinds(&vault)?));
                Ok(counts(&vault)?)
            }
            Err(e) => Err(crate::diagnose::code(Some(Step::Unlock), &e)
                .map_or_else(|| "not unlocked".to_owned(), |code| code.to_string())),
        }
    } else {
        Err("no vault".to_owned())
    };
    let text = report.render(&rs_pass_diagnostics::logs::dir(&data_dir));
    outln!("{text}")?;
    if let Some(file) = &args.output {
        match args.format {
            ReportFormat::Text => crate::secret_file::create(file, text.as_bytes())?,
            ReportFormat::Zip => {
                let writer = crate::secret_file::open(file)?;
                rs_pass_diagnostics::archive::write(writer, &text)
                    .context("cannot write diagnostic archive")?;
            }
        }
        eprintln!("saved to {}", file.display());
    }
    Ok(())
}

fn yes(on: bool) -> String {
    if on { "yes" } else { "no" }.to_owned()
}

fn sync_kinds(vault: &Vault) -> anyhow::Result<String> {
    let kinds: Vec<&str> = [
        (vault.sync_folder()?.is_some(), "folder"),
        (vault.sync_server()?.is_some(), "server"),
        (vault.sync_p2p()?.is_some(), "direct"),
    ]
    .into_iter()
    .filter_map(|(on, kind)| on.then_some(kind))
    .collect();
    Ok(if kinds.is_empty() {
        "off".to_owned()
    } else {
        kinds.join(", ")
    })
}

fn counts(vault: &Vault) -> anyhow::Result<Vec<(String, usize)>> {
    let mut counts = BTreeMap::new();
    for row in vault.list(Scope::Active)? {
        *counts.entry(crate::kind::name(row.item_type)).or_insert(0) += 1;
    }
    Ok(counts
        .into_iter()
        .map(|(kind, n)| (kind.to_owned(), n))
        .collect())
}
