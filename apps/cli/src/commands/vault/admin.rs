use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail, ensure};
use clap::Subcommand;
use rs_pass_model::{DeviceId, VaultId};
use rs_pass_vault::{AdminOperation, ServiceAccount, Vault};
use zeroize::Zeroizing;

use super::RoleArg;
use crate::session::Context;

#[derive(Debug, clap::Args)]
pub(crate) struct Args {
    /// New approval file to give the server operator.
    #[arg(long)]
    output: PathBuf,
    #[command(subcommand)]
    action: Action,
}

#[derive(Debug, Subcommand)]
enum Action {
    /// Create a service account and write its token to a separate new file.
    CreateService {
        /// Service account name shown in the panel.
        #[arg(long)]
        name: String,
        /// Role to grant the service account.
        #[arg(long, value_enum, default_value = "viewer")]
        role: RoleArg,
        /// New file for the service account token.
        #[arg(long)]
        token_file: PathBuf,
    },
    /// Grant an existing service account access and write its updated token separately.
    AddService {
        /// Existing service account token file.
        #[arg(long)]
        token_file: PathBuf,
        /// Role to grant for this vault.
        #[arg(long, value_enum, default_value = "viewer")]
        role: RoleArg,
        /// New file for the updated token.
        #[arg(long)]
        out: PathBuf,
    },
    /// Change a service account role using the device and member ids shown in the panel.
    SetServiceRole {
        /// Full service account device ID.
        device: DeviceId,
        /// Full service account member ID.
        member: VaultId,
        /// New role for the service account.
        role: RoleArg,
    },
    /// Remove a service account using the device and member ids shown in the panel.
    RemoveService {
        /// Full service account device ID.
        device: DeviceId,
        /// Full service account member ID.
        member: VaultId,
    },
    /// Revoke a device using its full id.
    RevokeDevice {
        /// Full ID of the device to revoke.
        device: DeviceId,
    },
}

pub(super) fn prepare(ctx: &mut Context, args: &Args) -> anyhow::Result<()> {
    require_new_path(&args.output)?;
    let (operation, token_file) = operation(&args.action)?;
    if let Some(token_file) = token_file {
        ensure!(
            args.output != token_file,
            "choose separate approval and token files"
        );
        require_new_path(token_file)?;
    }
    let (vault, kek, _) = ctx.unlock_account_fresh()?;
    let id = vault.id();
    drop(vault);
    let stage = tempfile::tempdir()?;
    let path = stage.path().join("vault.rspass");
    rs_pass_vault::backup(&ctx.path, &path)?;
    let mut vault = Vault::unlock_with_key(&path, &kek)?;
    let prepared = vault.prepare_admin_change(operation)?;
    let mut approval = stage_output(&args.output)?;
    approval.write_all(&prepared.approval)?;
    approval.as_file().sync_all()?;
    if let (Some(file), Some(token)) = (token_file, prepared.token) {
        let mut credential = stage_output(file)?;
        credential.write_all(token.as_bytes())?;
        credential.write_all(b"\n")?;
        credential.as_file().sync_all()?;
        drop(
            credential
                .persist_noclobber(file)
                .context("write new service token file")?,
        );
        if let Err(error) = approval.persist_noclobber(&args.output) {
            std::fs::remove_file(file).with_context(|| {
                format!("approval could not be written ({error}); cannot remove its new service token file")
            })?;
            return Err(error).context("write new admin approval file");
        }
    } else {
        approval
            .persist_noclobber(&args.output)
            .context("write new admin approval file")?;
    }
    eprintln!(
        "Approval prepared for vault {id}, device {}.",
        prepared.device
    );
    Ok(())
}

fn require_new_path(path: &Path) -> anyhow::Result<()> {
    match path.symlink_metadata() {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("check {}", path.display())),
        Ok(_) => bail!("output already exists: {}", path.display()),
    }
}

fn stage_output(path: &Path) -> std::io::Result<tempfile::NamedTempFile> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    tempfile::NamedTempFile::new_in(parent)
}

fn operation(action: &Action) -> anyhow::Result<(AdminOperation<'_>, Option<&Path>)> {
    Ok(match action {
        Action::CreateService {
            name,
            role,
            token_file,
        } => (
            AdminOperation::CreateService {
                name,
                role: (*role).into(),
            },
            Some(token_file),
        ),
        Action::AddService {
            token_file,
            role,
            out,
        } => {
            let account = Box::new(read_account(token_file)?);
            (
                AdminOperation::AddService {
                    account,
                    role: (*role).into(),
                },
                Some(out),
            )
        }
        Action::SetServiceRole {
            device,
            member,
            role,
        } => (
            AdminOperation::SetServiceRole {
                device: *device,
                member: *member,
                role: (*role).into(),
            },
            None,
        ),
        Action::RemoveService { device, member } => (
            AdminOperation::RemoveService {
                device: *device,
                member: *member,
            },
            None,
        ),
        Action::RevokeDevice { device } => (AdminOperation::RevokeDevice(*device), None),
    })
}

fn read_account(path: &Path) -> anyhow::Result<ServiceAccount> {
    const MAX_TOKEN: usize = 64 * 1024;
    if !path.metadata()?.is_file() {
        bail!("service token must be a regular file");
    }
    let mut bytes = Zeroizing::new(vec![0; MAX_TOKEN + 1]);
    let mut file = std::fs::File::open(path)?;
    let mut len = 0;
    while len < bytes.len() {
        let count = file.read(&mut bytes[len..])?;
        if count == 0 {
            break;
        }
        len += count;
    }
    ensure!(len <= MAX_TOKEN, "service token exceeds 64 KiB");
    Ok(ServiceAccount::parse(std::str::from_utf8(&bytes[..len])?)?)
}
