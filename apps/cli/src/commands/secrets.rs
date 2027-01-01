//! `rs-pass secrets …` (`docs/product/dev-secrets.md`) and top-level `read`.

#[cfg(unix)]
mod fifo;
mod foreground;
mod output;
mod ring;
pub(crate) mod service;
#[cfg(test)]
mod tests;

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context as _, bail};
use clap::{Args, Subcommand, ValueEnum};
use rs_pass_crypto::UserPublicKey;
use rs_pass_devsecrets::{Format, KeyRing, RecipientInfo, Recipients};
use secrecy::SecretString;
use zeroize::Zeroizing;

use crate::input::Input;
use crate::session::Context;
use foreground::Foreground;
use output::write_atomic;
use ring::{VaultRing, read_reference};

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum FormatArg {
    Json,
    Yaml,
    Toml,
    Env,
    Ini,
    Binary,
}

impl From<FormatArg> for Format {
    fn from(f: FormatArg) -> Self {
        match f {
            FormatArg::Json => Self::Json,
            FormatArg::Yaml => Self::Yaml,
            FormatArg::Toml => Self::Toml,
            FormatArg::Env => Self::Env,
            FormatArg::Ini => Self::Ini,
            FormatArg::Binary => Self::Binary,
        }
    }
}

#[derive(Debug, Args)]
pub(crate) struct FileArgs {
    /// File, or `-` for stdin (then --format is required).
    file: PathBuf,
    /// Default: from the file extension.
    #[arg(long, value_enum)]
    format: Option<FormatArg>,
}

#[derive(Debug, Args)]
pub(crate) struct Output {
    /// Write here instead of stdout.
    #[arg(short, long, conflicts_with = "in_place")]
    output: Option<PathBuf>,
    /// Replace the input file.
    #[arg(long)]
    in_place: bool,
}

#[derive(Debug, Subcommand)]
pub(crate) enum SecretsCommand {
    /// Encrypt a plaintext file for this vault (and `--recipient` user keys).
    Encrypt {
        #[command(flatten)]
        file: FileArgs,
        #[command(flatten)]
        out: Output,
        /// User public key (`rspk1-…`, from `secrets pubkey`); repeatable.
        #[arg(long = "recipient")]
        recipients: Vec<String>,
        /// Do not add this vault as recipient (user keys only).
        #[arg(long)]
        no_vault: bool,
    },
    /// Decrypt to stdout (or `-o`); `rs-pass://` references stay unless `--resolve`.
    Decrypt {
        #[command(flatten)]
        file: FileArgs,
        #[command(flatten)]
        out: Output,
        /// Replace `rs-pass://` references with the item fields they name.
        #[arg(long)]
        resolve: bool,
    },
    /// Edit in `$EDITOR`; only changed values get new ciphertext.
    Edit {
        #[command(flatten)]
        file: FileArgs,
    },
    /// Run a command with the file's top-level values as environment variables.
    ExecEnv {
        #[command(flatten)]
        file: FileArgs,
        /// Command and its arguments, after `--`.
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Run a command with the decrypted file at a temporary path (`{}` in the arguments).
    ExecFile {
        #[command(flatten)]
        file: FileArgs,
        /// Stream once through a named pipe instead of a regular file (Unix only).
        #[arg(long)]
        fifo: bool,
        /// Command and its arguments, after `--`; `{}` = the temporary file.
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Add or remove user recipients; move the vault wrap to the current key epoch.
    Updatekeys {
        #[command(flatten)]
        file: FileArgs,
        /// User public key (`rspk1-…`) to add; repeatable.
        #[arg(long = "recipient")]
        add: Vec<String>,
        /// Fingerprint (hex, from `secrets recipients`) to remove; repeatable.
        #[arg(long)]
        remove: Vec<String>,
    },
    /// New data key; every value re-encrypted.
    Rotate {
        #[command(flatten)]
        file: FileArgs,
        /// Replace the complete recipient roster with this vault and explicit user keys.
        #[arg(long)]
        replace_recipients: bool,
        /// Trusted user public key to retain; repeatable, never read from source metadata.
        #[arg(long = "recipient", requires = "replace_recipients")]
        recipients: Vec<String>,
        /// Exclude this vault from the replacement roster (user keys only).
        #[arg(long, requires = "replace_recipients")]
        no_vault: bool,
    },
    /// List recipients; flags a vault wrap from an older key epoch.
    Recipients {
        #[command(flatten)]
        file: FileArgs,
        /// JSON (`docs/product/cli.md` § Output).
        #[arg(long)]
        json: bool,
    },
    /// Print this vault user's public key for others' `--recipient`.
    Pubkey,
    /// Import a foreign encrypted file.
    #[command(subcommand)]
    Import(ImportCommand),
}

#[derive(Debug, Subcommand)]
pub(crate) enum ImportCommand {
    /// ansible-vault whole file or YAML inline `!vault` values → rs-pass encrypted file.
    AnsibleVault {
        /// ansible-vault encrypted file, or YAML containing inline `!vault` values.
        file: PathBuf,
        /// Format of the decrypted content (default: from the name, else yaml).
        #[arg(long, value_enum)]
        format: Option<FormatArg>,
        /// Write here instead of stdout.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}

#[derive(Debug, Args)]
pub(crate) struct ReadArgs {
    /// `rs-pass://<vault id or ->/<item>/<field>`
    reference: String,
}

fn format_of(args: &FileArgs) -> anyhow::Result<Format> {
    match (args.format, args.file.as_os_str() == "-") {
        (Some(f), _) => Ok(f.into()),
        (None, true) => bail!("--format is required when reading stdin"),
        (None, false) => Ok(Format::from_name(&args.file.to_string_lossy())),
    }
}

fn read_input(input: &mut Input, path: &Path) -> anyhow::Result<Vec<u8>> {
    if path.as_os_str() == "-" {
        return input.rest();
    }
    std::fs::read(path).with_context(|| format!("cannot read {}", path.display()))
}

fn emit(file: &FileArgs, out: &Output, source: &[u8], bytes: &[u8]) -> anyhow::Result<()> {
    match (&out.output, out.in_place) {
        (Some(path), _) => write_atomic(
            path,
            bytes,
            (file.file.as_os_str() != "-").then_some((&file.file, source)),
            None,
        ),
        (None, true) if file.file.as_os_str() != "-" => {
            write_atomic(&file.file, bytes, Some((&file.file, source)), None)
        }
        (None, true) => bail!("--in-place needs a file, not stdin"),
        (None, false) => Ok(std::io::stdout().write_all(bytes)?),
    }
}

fn parse_keys(texts: &[String]) -> anyhow::Result<Vec<UserPublicKey>> {
    texts
        .iter()
        .map(|t| UserPublicKey::parse(t).context("invalid --recipient public key"))
        .collect()
}

pub(crate) fn read(ctx: &mut Context, args: &ReadArgs) -> anyhow::Result<()> {
    let vault = ctx.unlock()?;
    let value = read_reference(&vault, &args.reference)?;
    outln!("{}", value.as_str())?;
    Ok(())
}

pub(crate) fn run(ctx: &mut Context, command: SecretsCommand) -> anyhow::Result<()> {
    if let SecretsCommand::Import(ImportCommand::AnsibleVault {
        file,
        format,
        output,
    }) = command
    {
        return import_ansible(ctx, &file, format, output.as_deref());
    }
    let vault = ctx.unlock()?;
    let ring = VaultRing(&vault);
    let input = &mut ctx.input;
    match command {
        SecretsCommand::Encrypt {
            file,
            out,
            recipients,
            no_vault,
        } => encrypt(input, &ring, &file, &out, &recipients, no_vault),
        SecretsCommand::Decrypt { file, out, resolve } => {
            let source = read_input(input, &file.file)?;
            let plain = rs_pass_devsecrets::decrypt(&source, format_of(&file)?, &ring, resolve)?;
            emit(&file, &out, &source, &plain)
        }
        SecretsCommand::Edit { file } => edit(input, &ring, &file),
        SecretsCommand::ExecEnv { file, command } => {
            exit_like(exec_env(input, &ring, &file, &command)?)
        }
        SecretsCommand::ExecFile {
            file,
            fifo,
            command,
        } => exit_like(exec_file(input, &ring, &file, &command, fifo)?),
        SecretsCommand::Updatekeys { file, add, remove } => {
            update_keys(input, &ring, &file, &add, &remove)
        }
        SecretsCommand::Rotate {
            file,
            replace_recipients,
            recipients,
            no_vault,
        } => rotate(
            input,
            &ring,
            &file,
            replace_recipients,
            &recipients,
            no_vault,
        ),
        SecretsCommand::Recipients { file, json } => recipients(input, &vault, &file, json),
        SecretsCommand::Pubkey => {
            outln!("{}", vault.user_public_key()?.to_text())?;
            Ok(())
        }
        SecretsCommand::Import(_) => unreachable!("handled above"),
    }
}

fn encrypt(
    input: &mut Input,
    ring: &VaultRing<'_>,
    file: &FileArgs,
    out: &Output,
    recipients: &[String],
    no_vault: bool,
) -> anyhow::Result<()> {
    let format = format_of(file)?;
    let recipients = Recipients {
        vault: !no_vault,
        users: parse_keys(recipients)?,
    };
    if recipients.users.is_empty() && !recipients.vault {
        bail!("no recipient: drop --no-vault or add --recipient");
    }
    let source = Zeroizing::new(read_input(input, &file.file)?);
    let bytes = rs_pass_devsecrets::encrypt(&source, format, &recipients, ring)?;
    emit(file, out, &source, &bytes)
}

fn update_keys(
    input: &mut Input,
    ring: &VaultRing<'_>,
    file: &FileArgs,
    add: &[String],
    remove: &[String],
) -> anyhow::Result<()> {
    let format = format_of(file)?;
    let source = read_input(input, &file.file)?;
    let bytes = rs_pass_devsecrets::update_keys(&source, format, &parse_keys(add)?, remove, ring)?;
    write_atomic(&file.file, &bytes, Some((&file.file, &source)), None)
}

fn rotate(
    input: &mut Input,
    ring: &VaultRing<'_>,
    file: &FileArgs,
    replace_recipients: bool,
    keys: &[String],
    no_vault: bool,
) -> anyhow::Result<()> {
    let recipients = if replace_recipients {
        let recipients = Recipients {
            vault: !no_vault,
            users: parse_keys(keys)?,
        };
        if recipients.users.is_empty() && !recipients.vault {
            bail!("no recipient: drop --no-vault or add --recipient");
        }
        Some(recipients)
    } else {
        None
    };
    let format = format_of(file)?;
    let source = read_input(input, &file.file)?;
    let bytes = match recipients {
        Some(recipients) => {
            rs_pass_devsecrets::rotate_for_recipients(&source, format, &recipients, ring)?
        }
        None => rs_pass_devsecrets::rotate(&source, format, ring)?,
    };
    write_atomic(&file.file, &bytes, Some((&file.file, &source)), None)
}

/// `secrets recipients --json`.
#[derive(Debug, serde::Serialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
enum RecipientOut {
    /// `stale`: wrapped under an older key epoch of this vault.
    Vault {
        vault: String,
        epoch: u32,
        stale: bool,
    },
    User {
        fingerprint: String,
    },
}

fn recipients(
    input: &mut Input,
    vault: &rs_pass_vault::Vault,
    file: &FileArgs,
    json: bool,
) -> anyhow::Result<()> {
    let found = rs_pass_devsecrets::recipients(&read_input(input, &file.file)?, format_of(file)?)?;
    if json {
        let out: Vec<RecipientOut> = found
            .into_iter()
            .map(|r| match r {
                RecipientInfo::Vault { vault: id, epoch } => RecipientOut::Vault {
                    vault: id.to_string(),
                    epoch,
                    stale: id == vault.id() && epoch < vault.key_epoch(),
                },
                RecipientInfo::User { fingerprint } => RecipientOut::User { fingerprint },
            })
            .collect();
        return crate::view::json(&out);
    }
    for r in found {
        match r {
            RecipientInfo::Vault { vault: id, epoch }
                if id == vault.id() && epoch < vault.key_epoch() =>
            {
                outln!("vault {id} epoch {epoch}  STALE: run `rs-pass secrets updatekeys`")?;
            }
            RecipientInfo::Vault { vault: id, epoch } => outln!("vault {id} epoch {epoch}")?,
            RecipientInfo::User { fingerprint } => outln!("user  {fingerprint}")?,
        }
    }
    Ok(())
}

/// 0600 temp file inside a 0700 temp dir, removed on drop.
pub(crate) fn private_temp(
    name_hint: &Path,
    contents: &[u8],
) -> anyhow::Result<(tempfile::TempDir, PathBuf)> {
    let (dir, path) = private_path(name_hint)?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(&path)?.write_all(contents)?;
    Ok((dir, path))
}

fn private_path(name_hint: &Path) -> anyhow::Result<(tempfile::TempDir, PathBuf)> {
    let mut builder = tempfile::Builder::new();
    builder.prefix("rs-pass-");
    // tempfile creates directories with the umask default (often 0755) unless told.
    #[cfg(unix)]
    builder.permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700));
    let dir = builder.tempdir().context("cannot create temp dir")?;
    let name = name_hint.file_name().map_or_else(
        || "secrets".into(),
        |n| n.to_string_lossy().replace(".rs-pass", ""),
    );
    let path = dir.path().join(name);
    Ok((dir, path))
}

fn edit(input: &mut Input, ring: &VaultRing<'_>, file: &FileArgs) -> anyhow::Result<()> {
    let format = format_of(file)?;
    let old = read_input(input, &file.file)?;
    let plain = rs_pass_devsecrets::decrypt(&old, format, ring, false)?;
    let editor = std::env::var("VISUAL")
        .or_else(|_| std::env::var("EDITOR"))
        .unwrap_or_else(|_| "vi".into());
    let foreground = Foreground::new()?;
    let edited = foreground.run(
        &file.file,
        &plain,
        &editor,
        |cmd, path| {
            cmd.arg(path);
        },
        |status, path| {
            if !status.success() {
                bail!("{editor} exited with {status}; file unchanged");
            }
            Ok(Zeroizing::new(std::fs::read(path)?))
        },
    )?;
    let bytes = rs_pass_devsecrets::reencrypt(&old, &edited, format, ring)?;
    foreground.check()?;
    if bytes != old {
        write_atomic(
            &file.file,
            &bytes,
            Some((&file.file, &old)),
            Some(&foreground),
        )?;
    }
    Ok(())
}

fn exec_env(
    input: &mut Input,
    ring: &impl KeyRing,
    file: &FileArgs,
    command: &[String],
) -> anyhow::Result<std::process::ExitStatus> {
    let vars =
        rs_pass_devsecrets::env_values(&read_input(input, &file.file)?, format_of(file)?, ring)?;
    let (program, args) = command.split_first().context("no command")?;
    let mut child = Command::new(program);
    child.args(args).env_remove(super::service::TOKEN_ENV);
    for (name, value) in &vars {
        child.env(name, value.as_str());
    }
    child
        .status()
        .with_context(|| format!("cannot run {program}"))
}

fn exec_file(
    input: &mut Input,
    ring: &impl KeyRing,
    file: &FileArgs,
    command: &[String],
    fifo: bool,
) -> anyhow::Result<std::process::ExitStatus> {
    if fifo && cfg!(not(unix)) {
        bail!("--fifo is only supported on Unix");
    }
    let plain = rs_pass_devsecrets::decrypt(
        &read_input(input, &file.file)?,
        format_of(file)?,
        ring,
        true,
    )?;
    #[cfg(unix)]
    if fifo {
        return fifo::run(&file.file, &plain, command);
    }
    let (program, args) = command.split_first().context("no command")?;
    Foreground::new()?.run(
        &file.file,
        &plain,
        program,
        |cmd, path| {
            let shown = path.to_string_lossy();
            cmd.args(args.iter().map(|a| a.replace("{}", &shown)))
                .env_remove(super::service::TOKEN_ENV);
        },
        |status, _| Ok(status),
    )
}

/// Propagate the child's exit code.
pub(crate) fn exit_like(status: std::process::ExitStatus) -> anyhow::Result<()> {
    match status.code() {
        Some(0) => Ok(()),
        Some(code) => std::process::exit(code),
        None => bail!("command terminated by a signal"),
    }
}

fn import_ansible(
    ctx: &mut Context,
    file: &Path,
    format: Option<FormatArg>,
    output: Option<&Path>,
) -> anyhow::Result<()> {
    let vault = ctx.unlock()?;
    let password = ctx
        .input
        .secret("ansible-vault password")?
        .context("password is empty")?;
    let format = format.map_or_else(
        || match Format::from_name(&file.to_string_lossy()) {
            Format::Binary => Format::Yaml,
            other => other,
        },
        Format::from,
    );
    let plain = rs_pass_devsecrets::ansible_vault_import(
        &read_input(&mut ctx.input, file)?,
        &SecretString::from(password),
        format,
    )?;
    let ring = VaultRing(&vault);
    let recipients = Recipients {
        vault: true,
        users: Vec::new(),
    };
    let bytes = rs_pass_devsecrets::encrypt(&plain, format, &recipients, &ring)?;
    match output {
        Some(path) => write_atomic(path, &bytes, None, None),
        None => Ok(std::io::stdout().write_all(&bytes)?),
    }
}
