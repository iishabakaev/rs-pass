mod journal;

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context as _, ensure};
use clap::Args;
use rs_pass_generator::{PasswordRules, password};
use rs_pass_model::{Item, ItemId, ItemKind, SecretText, VaultId};
use rs_pass_vault::{ServiceAccount, Vault};
use secrecy::ExposeSecret as _;
use serde::Serialize;
use subtle::ConstantTimeEq as _;
use tokio::io::AsyncWriteExt as _;
use zeroize::Zeroizing;

use super::TokenArgs;
use journal::{Journal, Pending};

#[derive(Debug, Args)]
pub(crate) struct RotateArgs {
    #[command(flatten)]
    token: TokenArgs,
    /// Full vault UUID from the service-account token.
    #[arg(long)]
    vault_id: VaultId,
    /// Full item UUID.
    #[arg(long)]
    item: ItemId,
    /// A login's password or an API credential's key or secret.
    #[arg(long)]
    field: String,
    /// Existing private directory dedicated to this rotation job.
    #[arg(long)]
    state_dir: PathBuf,
    /// Monotonically increasing schedule ID. Retry with the original ID.
    #[arg(long)]
    operation: u64,
    /// Absolute adapter executable and its non-secret arguments after --.
    #[arg(last = true, required = true)]
    adapter: Vec<String>,
}

#[derive(Serialize)]
struct Request<'a> {
    operation: u64,
    current: &'a str,
    replacement: &'a str,
}

pub(super) fn run(args: &RotateArgs) -> anyhow::Result<()> {
    ensure!(args.operation != 0, "rotation operation must be positive");
    ensure!(
        args.adapter
            .first()
            .is_some_and(|p| Path::new(p).is_absolute()),
        "rotation adapter must be an absolute executable path"
    );
    let account = args
        .token
        .account()
        .map_err(|_| anyhow::anyhow!("rotation token is unavailable or invalid"))?;
    ensure!(
        account.vaults().contains(&args.vault_id),
        "vault is unavailable"
    );
    let journal = Journal::open(args, &account)?;
    let state = journal.read()?;
    if state.pending.is_none() && state.operation >= args.operation {
        return Ok(());
    }
    ensure!(
        state.pending.is_none() || state.operation == args.operation,
        "an earlier rotation must be retried with its original operation ID"
    );
    let cache = tempfile::tempdir_in(&args.state_dir).context("cannot create rotation cache")?;
    let mut vault = fresh(&account, args.vault_id, cache.path())?;
    let item = get(&vault, args)?;
    let current = credential(&item, &args.field)?;
    let pending = if let Some(pending) = state.pending {
        pending
    } else {
        let pending = prepare(current)?;
        journal.write(args.operation, Some(&pending))?;
        pending
    };
    ensure!(
        matches_value(current, &pending.current) || matches_value(current, &pending.replacement),
        "vault credential changed during rotation"
    );
    // Even after a previous relay write, confirm the target before completing recovery.
    apply(args, &pending)?;
    sync(&mut vault)?;
    save(&mut vault, args, &pending)?;
    drop(vault);
    let verified = fresh(&account, args.vault_id, cache.path())?;
    let saved = get(&verified, args)?;
    ensure!(
        matches_value(credential(&saved, &args.field)?, &pending.replacement),
        "rotation could not confirm the relay write"
    );
    journal.write(args.operation, None)
}

fn fresh(account: &ServiceAccount, vault: VaultId, cache: &Path) -> anyhow::Result<Vault> {
    let (vault, report) = account
        .open_with_report(vault, cache)
        .map_err(|_| anyhow::anyhow!("rotation relay read failed"))?;
    checked(&report)?;
    vault
        .check_writable()
        .map_err(|_| anyhow::anyhow!("rotation requires vault write access"))?;
    Ok(vault)
}

fn sync(vault: &mut Vault) -> anyhow::Result<()> {
    let report = vault
        .sync_now()
        .map_err(|_| anyhow::anyhow!("rotation relay synchronization failed"))?;
    checked(&report)?;
    vault
        .check_writable()
        .map_err(|_| anyhow::anyhow!("rotation requires vault write access"))
}

fn checked(report: &rs_pass_vault::SyncReport) -> anyhow::Result<()> {
    ensure!(
        report.exchanged && report.errors.is_empty() && report.transport_errors.is_empty(),
        "rotation relay synchronization failed"
    );
    Ok(())
}

fn get(vault: &Vault, args: &RotateArgs) -> anyhow::Result<Item> {
    let item = vault
        .get(args.item)
        .map_err(|_| anyhow::anyhow!("rotation item is unavailable"))?;
    ensure!(item.deleted_at.is_none(), "rotation item is unavailable");
    Ok(item)
}

fn credential_slot<'a>(
    kind: &'a mut ItemKind,
    field: &str,
) -> anyhow::Result<&'a mut Option<SecretText>> {
    match (kind, field) {
        (ItemKind::Login(value), "password") => Ok(&mut value.password),
        (ItemKind::ApiCredential(value), "key") => Ok(&mut value.key),
        (ItemKind::ApiCredential(value), "secret") => Ok(&mut value.secret),
        _ => anyhow::bail!("unsupported rotation field"),
    }
}

fn credential<'a>(item: &'a Item, field: &str) -> anyhow::Result<&'a str> {
    let value = match (&item.kind, field) {
        (ItemKind::Login(value), "password") => value.password.as_ref(),
        (ItemKind::ApiCredential(value), "key") => value.key.as_ref(),
        (ItemKind::ApiCredential(value), "secret") => value.secret.as_ref(),
        _ => anyhow::bail!("unsupported rotation field"),
    };
    value
        .map(SecretText::expose)
        .filter(|v| !v.is_empty() && v.len() <= 16_384)
        .context("rotation credential is missing or exceeds 16 KiB")
}

fn prepare(current: &str) -> anyhow::Result<Pending> {
    let replacement = password(&PasswordRules {
        length: 40,
        symbols: false,
        ..PasswordRules::default()
    })?;
    ensure!(
        !matches_value(current, replacement.expose_secret()),
        "replacement matches current value"
    );
    Ok(Pending {
        current: Zeroizing::new(current.to_owned()),
        replacement: Zeroizing::new(replacement.expose_secret().to_owned()),
    })
}

fn matches_value(left: &str, right: &str) -> bool {
    bool::from(left.as_bytes().ct_eq(right.as_bytes()))
}

fn save(vault: &mut Vault, args: &RotateArgs, pending: &Pending) -> anyhow::Result<()> {
    let mut item = get(vault, args)?;
    let current = credential(&item, &args.field)?;
    if matches_value(current, &pending.replacement) {
        return Ok(());
    }
    ensure!(
        matches_value(current, &pending.current),
        "vault credential changed during rotation"
    );
    *credential_slot(&mut item.kind, &args.field)? =
        Some(SecretText::from((*pending.replacement).clone()));
    vault
        .put(item)
        .map_err(|_| anyhow::anyhow!("rotation vault write failed"))?;
    sync(vault)
}

fn apply(args: &RotateArgs, pending: &Pending) -> anyhow::Result<()> {
    let (program, adapter_options) = args
        .adapter
        .split_first()
        .context("missing rotation adapter")?;
    let mut input = Zeroizing::new(Vec::with_capacity(6 * pending.current.len() + 512));
    serde_json::to_writer(
        &mut *input,
        &Request {
            operation: args.operation,
            current: &pending.current,
            replacement: &pending.replacement,
        },
    )
    .map_err(|_| anyhow::anyhow!("rotation adapter input failed"))?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("cannot start rotation adapter runtime")?;
    runtime.block_on(async {
        let mut command = tokio::process::Command::new(program);
        command
            .args(adapter_options)
            .env_clear()
            .envs(adapter_environment())
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let mut child = command
            .spawn()
            .map_err(|_| anyhow::anyhow!("cannot start rotation adapter"))?;
        let result = tokio::time::timeout(Duration::from_secs(60), async {
            let mut stdin = child
                .stdin
                .take()
                .context("missing rotation adapter stdin")?;
            stdin.write_all(&input).await?;
            drop(stdin);
            ensure!(
                child.wait().await?.success(),
                "rotation adapter refused the replacement"
            );
            Ok::<_, anyhow::Error>(())
        })
        .await;
        if matches!(result, Ok(Ok(()))) {
            return Ok(());
        }
        let _ = child.kill().await;
        anyhow::bail!("rotation adapter failed; retry the same operation")
    })
}

fn adapter_environment() -> impl Iterator<Item = (&'static str, OsString)> {
    ["SystemRoot", "WINDIR", "TEMP", "TMP", "TMPDIR"]
        .into_iter()
        .filter_map(|name| std::env::var_os(name).map(|value| (name, value)))
}
