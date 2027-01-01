use std::path::{Path, PathBuf};

use anyhow::Context as _;
use clap::{Args, ValueEnum};
use rs_pass_import_export::{Format, ImportOptions, detect};

use rs_pass_vault::{DuplicateReason, ImportReport};
use secrecy::SecretString;
use zeroize::Zeroizing;

use super::{Usage, now};
use crate::session::Context;

#[derive(Debug, Args)]
pub(crate) struct ImportArgs {
    /// File exported from another password manager or by `rs-pass export`.
    file: PathBuf,
    /// Source format; detected from the content when omitted.
    #[arg(long, value_enum)]
    format: Option<SourceFormat>,
    /// `KeePass` key file.
    #[arg(long)]
    keyfile: Option<PathBuf>,
    /// Report counts per type, warnings and duplicates of logins already in the vault (same
    /// site and username); change nothing.
    #[arg(long)]
    dry_run: bool,
    /// Leave out the logins `--dry-run` lists as duplicates; their new passkeys go to the login
    /// each one duplicates.
    #[arg(long)]
    skip_duplicates: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum SourceFormat {
    BitwardenJson,
    BitwardenCsv,
    ChromeCsv,
    FirefoxCsv,
    AppleCsv,
    Keepass,
    #[value(name = "1password")]
    OnePassword,
    RsPassCsv,
    /// Encrypted `rs-pass export --format native`.
    RsPass,
    /// FIDO Credential Exchange Format JSON (also `rs-pass export --format cxf`).
    Cxf,
}

impl From<SourceFormat> for Format {
    fn from(format: SourceFormat) -> Self {
        match format {
            SourceFormat::BitwardenJson => Self::BitwardenJson,
            SourceFormat::BitwardenCsv => Self::BitwardenCsv,
            SourceFormat::ChromeCsv => Self::ChromeCsv,
            SourceFormat::FirefoxCsv => Self::FirefoxCsv,
            SourceFormat::AppleCsv => Self::AppleCsv,
            SourceFormat::Keepass => Self::KeePass,
            SourceFormat::OnePassword => Self::OnePassword,
            SourceFormat::RsPassCsv => Self::RsPassCsv,
            SourceFormat::RsPass => Self::RsPassNative,
            SourceFormat::Cxf => Self::Cxf,
        }
    }
}

pub(crate) fn run(ctx: &mut Context, args: &ImportArgs) -> anyhow::Result<()> {
    let bytes = read(&args.file)?;
    let format = format_of(args, &bytes)?;
    let keyfile = args.keyfile.as_deref().map(read).transpose()?;
    let mut vault = ctx.unlock()?;
    let password = file_password(ctx, format, &args.file)?;
    let options = ImportOptions {
        vault_id: vault.id(),
        now: now()?,
        password: password.as_ref(),
        keyfile: keyfile.as_ref().map(|k| k.as_slice()),
    };
    let imported = rs_pass_import_export::import(format, &bytes, &options)
        .with_context(|| format!("cannot import {}", args.file.display()))?;
    for warning in &imported.warnings {
        eprintln!("warning: {}: {}", warning.item, warning.kind);
    }
    let warnings = imported.warnings.len();
    if args.dry_run {
        let preview = vault.import_preview(&imported.items)?;
        let types: Vec<String> = preview
            .by_type
            .iter()
            .map(|(kind, n)| format!("{n} {}", crate::kind::name(*kind)))
            .collect();
        for dup in &preview.duplicates {
            let of = match (dup.reason, dup.existing.is_some()) {
                (DuplicateReason::SameLogin, true) => {
                    "same site and username as a login in the vault"
                }
                (DuplicateReason::SameLogin, false) => {
                    "same site and username as an earlier entry of the file"
                }
                (DuplicateReason::Identical, true) => "identical to an item in the vault",
                (DuplicateReason::Identical, false) => "identical to an earlier entry of the file",
            };
            let passkeys = match dup.passkeys {
                0 => String::new(),
                n => format!("; --skip-duplicates adds its {n} new passkeys there"),
            };
            eprintln!("duplicate: {} ({of}{passkeys})", dup.title);
        }
        eprintln!(
            "Would import {} items from {format} ({}; {} in trash), {} duplicates, {warnings} warnings",
            preview.total,
            types.join(", "),
            preview.trashed,
            preview.duplicates.len()
        );
        return Ok(());
    }
    let (report, skipped): (ImportReport, usize) = if args.skip_duplicates {
        vault.import_new(imported.items)?
    } else {
        (vault.import(imported.items)?, 0)
    };
    eprintln!(
        "Imported {} items from {format} ({} in trash), {skipped} duplicates skipped, {} passkeys added to the logins they duplicate, {warnings} warnings",
        report.added, report.trashed, report.passkeys_added
    );
    Ok(())
}

fn format_of(args: &ImportArgs, bytes: &[u8]) -> anyhow::Result<Format> {
    if let Some(format) = args.format {
        return Ok(format.into());
    }
    let name = args.file.file_name().and_then(|n| n.to_str());
    detect(name, bytes).ok_or_else(|| {
        Usage(format!(
            "cannot detect the format of {}; pass --format",
            args.file.display()
        ))
        .into()
    })
}

fn read(path: &Path) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    std::fs::read(path)
        .map(Zeroizing::new)
        .with_context(|| format!("cannot read {}", path.display()))
}

/// Asked after the vault credentials; empty = none (`KeePass` with key file only).
fn file_password(
    ctx: &mut Context,
    format: Format,
    file: &Path,
) -> anyhow::Result<Option<SecretString>> {
    if !matches!(format, Format::KeePass | Format::RsPassNative) {
        return Ok(None);
    }
    let label = format!("Password of {}", file.display());
    Ok(ctx.input.secret(&label)?.map(SecretString::from))
}
