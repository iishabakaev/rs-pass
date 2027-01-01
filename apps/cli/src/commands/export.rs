use std::path::PathBuf;

use anyhow::{Context as _, bail};
use clap::{Args, ValueEnum};
use rs_pass_crypto::KdfParams;
use rs_pass_generator::strength;
use rs_pass_import_export::{export_csv_with_warnings, export_cxf, export_native};
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use super::{Usage, now};
use crate::secret_file;
use crate::session::Context;

/// Below this zxcvbn score the export password is reported as weak.
const MIN_SCORE: u8 = 3;

#[derive(Debug, Args)]
pub(crate) struct ExportArgs {
    /// Output file; must not exist. Created with mode 0600.
    file: PathBuf,
    /// `native`: encrypted with an export password; `csv`, `cxf`: plaintext.
    #[arg(long, value_enum, default_value_t = ExportFormat::Native)]
    format: ExportFormat,
    /// Skip the plaintext confirmation of `--format csv` / `cxf`.
    #[arg(long)]
    yes: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ExportFormat {
    /// Unencrypted; every secret in clear.
    Csv,
    /// FIDO Credential Exchange Format JSON. Unencrypted; every secret and passkey in clear.
    Cxf,
    /// Encrypted with an export password; opens on any install.
    Native,
}

pub(crate) fn run(ctx: &mut Context, args: &ExportArgs) -> anyhow::Result<()> {
    if args.file.try_exists().unwrap_or(true) {
        bail!("file already exists: {}", args.file.display());
    }
    let plaintext = match args.format {
        ExportFormat::Csv => Some("CSV"),
        ExportFormat::Cxf => Some("CXF"),
        ExportFormat::Native => None,
    };
    if let Some(name) = plaintext
        && !args.yes
        && !ctx.input.is_terminal()
    {
        return Err(Usage(format!("{name} export needs --yes with --password-stdin")).into());
    }
    let vault = ctx.unlock_fresh()?;
    let items = vault.export().collect::<Result<Vec<_>, _>>()?;
    if let Some(name) = plaintext {
        confirm_plaintext(ctx, args, name, items.len())?;
    }
    let bytes = match args.format {
        ExportFormat::Csv | ExportFormat::Cxf => {
            let exported = if matches!(args.format, ExportFormat::Csv) {
                export_csv_with_warnings(&items)?
            } else {
                export_cxf(&items, now()?)?
            };
            for warning in &exported.warnings {
                eprintln!("warning: {}: {}", warning.item, warning.kind);
            }
            exported.bytes
        }
        ExportFormat::Native => {
            let password = export_password(ctx)?;
            Zeroizing::new(export_native(&items, &password, &KdfParams::V1, now()?)?)
        }
    };
    secret_file::create(&args.file, &bytes)?;
    eprintln!("Exported {} items to {}", items.len(), args.file.display());
    Ok(())
}

fn confirm_plaintext(
    ctx: &mut Context,
    args: &ExportArgs,
    name: &str,
    count: usize,
) -> anyhow::Result<()> {
    let what = if args.format == ExportFormat::Cxf {
        "password, passkey, note and secret field"
    } else {
        "password, note and secret field"
    };
    eprintln!(
        "WARNING: {name} export is NOT encrypted. Every {what} of {count} items is written in \
         plain text to {}. Anyone who can read the file gets them all. Delete it as soon as it \
         has been imported elsewhere.",
        args.file.display()
    );
    if !args.yes && !ctx.input.confirm("Write the unencrypted file?")? {
        bail!("aborted");
    }
    Ok(())
}

fn export_password(ctx: &mut Context) -> anyhow::Result<SecretString> {
    let password = SecretString::from(
        ctx.input
            .secret("Export password")?
            .context("export password is empty")?,
    );
    if ctx.input.is_terminal() {
        let repeat = ctx
            .input
            .secret("Repeat export password")?
            .unwrap_or_default();
        if repeat != password.expose_secret() {
            bail!("passwords differ");
        }
    }
    let score = strength(&password, &[]).score;
    if score < MIN_SCORE {
        eprintln!(
            "warning: weak export password (strength {score}/4); the file leaves this device, \
             consider `rs-pass generate --passphrase`"
        );
        if ctx.input.is_terminal() && !ctx.input.confirm("Use it anyway?")? {
            bail!("aborted");
        }
    }
    Ok(password)
}
