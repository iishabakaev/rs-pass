//! Local diagnostics, reviewed on stdout and optionally saved to a new private file.

use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use clap::{Subcommand, ValueEnum};
use rs_pass_server::{Config, Failure, LogFormat};

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Print a report without secrets, addresses, paths or free-form log messages.
    Report {
        /// Save the same report to a new file; existing files are never overwritten.
        #[arg(long)]
        output: Option<PathBuf>,
        /// Output file format. ZIP contains only report.txt; stdout stays text. Review before sending.
        #[arg(long, value_enum, default_value_t = ReportFormat::Text, requires = "output")]
        format: ReportFormat,
        /// Read a bounded JSON log tail; keep only severity, status and known error codes.
        #[arg(long)]
        log_file: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum ReportFormat {
    Text,
    Zip,
}

pub(crate) fn run(config_path: Option<&Path>, command: Command) -> anyhow::Result<()> {
    let Command::Report {
        output,
        format,
        log_file,
    } = command;
    // Parsing errors can quote secrets and paths; an unavailable section keeps the report safe.
    let config = Config::load(config_path).ok();
    crate::init_logs(config.as_ref().map_or(LogFormat::Json, |c| c.log_format));
    let text = tokio::runtime::Runtime::new()
        .map_err(|_| Failure::ReportRuntime)?
        .block_on(rs_pass_server::diagnostic_report(
            config.as_ref(),
            log_file.as_deref(),
        ));
    std::io::stdout()
        .lock()
        .write_all(text.as_bytes())
        .map_err(|_| Failure::ReportPrint)?;
    if let Some(path) = output {
        save(&path, &text, format)?;
    }
    Ok(())
}

fn save(path: &Path, text: &str, format: ReportFormat) -> anyhow::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path).map_err(|_| Failure::ReportCreate)?;
    match format {
        ReportFormat::Text => file
            .write_all(text.as_bytes())
            .map_err(|_| Failure::ReportWrite)?,
        ReportFormat::Zip => {
            rs_pass_diagnostics::archive::write(file, text).map_err(|_| Failure::ReportWrite)?;
        }
    }
    Ok(())
}
