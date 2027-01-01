//! `rs-pass ssh-agent`: serve `ssh_key` items to OpenSSH (`docs/product/ssh.md`).

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use anyhow::Context as _;
use clap::Args;
use rs_pass_model::{ItemId, ItemType};
use rs_pass_ssh_agent::{
    Approval, ApprovalRequest, Approver, HostLookup, KeyEntry, KeyError, Keys, KnownHostsLookup,
    SshAgent, entry_for, private_key_for,
};
use rs_pass_vault::{Scope, Vault};
use ssh_key::public::KeyData;

use crate::session::Context;

/// "This process" approvals last this long.
const REMEMBER: Duration = Duration::from_mins(10);

#[derive(Debug, Args)]
pub(crate) struct SshAgentArgs {
    /// Socket path (Unix) or pipe name (Windows). Default: a private temp directory;
    /// Windows: `\\.\pipe\openssh-ssh-agent`.
    #[arg(long)]
    socket: Option<PathBuf>,
}

/// Unlocked vault until `ssh-add -x`; then nothing is served (restart to unlock again).
struct VaultKeys(Mutex<Option<Vault>>);

impl Keys for VaultKeys {
    fn list(&self) -> Vec<KeyEntry> {
        let Ok(guard) = self.0.lock() else {
            return Vec::new();
        };
        let Some(vault) = guard.as_ref() else {
            return Vec::new();
        };
        ssh_items(vault)
            .into_iter()
            .filter_map(|(_, entry)| entry.ok())
            .collect()
    }

    fn private_key(&self, item: ItemId) -> Result<ssh_key::PrivateKey, KeyError> {
        let guard = self.0.lock().map_err(|_| KeyError::Locked)?;
        let vault = guard.as_ref().ok_or(KeyError::Locked)?;
        private_key_for(&vault.get(item).map_err(|_| KeyError::NotFound)?)
    }

    fn lock(&self) {
        if let Ok(mut guard) = self.0.lock() {
            *guard = None;
        }
        eprintln!("locked by ssh-add -x; restart `rs-pass ssh-agent` to unlock");
    }
}

/// Active `ssh_key` items with their agent entry, or why they are skipped.
fn ssh_items(vault: &Vault) -> Vec<(String, Result<KeyEntry, KeyError>)> {
    let Ok(rows) = vault.list(Scope::Active) else {
        return Vec::new();
    };
    rows.into_iter()
        .filter(|r| r.item_type == ItemType::SshKey)
        .map(|r| {
            let entry = vault
                .get(r.id)
                .map_err(|_| KeyError::NotFound)
                .and_then(|item| entry_for(&item)?.ok_or(KeyError::NotFound));
            (r.title, entry)
        })
        .collect()
}

/// Terminal prompt; one at a time.
struct TerminalApprover(Mutex<()>);

impl Approver for TerminalApprover {
    fn approve(&self, request: &ApprovalRequest) -> Approval {
        let Ok(_turn) = self.0.lock() else {
            return Approval::Deny;
        };
        let host = request.host.as_deref().unwrap_or("unknown host");
        let pid = request.peer.as_ref().map_or_else(
            || "unknown process".to_owned(),
            |p| {
                format!(
                    "process {} ({})",
                    p.pid,
                    p.exe.as_deref().unwrap_or("unknown executable")
                )
            },
        );
        let via = if request.forwarded {
            " (forwarded agent)"
        } else {
            ""
        };
        let prompt = format!(
            "Sign with {:?} ({}) for {host}, {pid}{via}?",
            request.key_title, request.fingerprint
        );
        let mut choices = vec!["No", "Once"];
        if !request.forwarded
            && request
                .peer
                .as_ref()
                .is_some_and(|p| p.start_time.is_some())
        {
            choices.push("This process for 10 minutes");
        }
        let picked = dialoguer::Select::new()
            .with_prompt(prompt)
            .items(&choices)
            .default(0)
            .interact_opt();
        match picked {
            Ok(Some(1)) => Approval::Once,
            Ok(Some(2)) => Approval::ForProcess(REMEMBER),
            _ => Approval::Deny,
        }
    }
}

/// `~/.ssh/known_hosts`, re-read per lookup so new hosts count without restart.
struct KnownHostsFile(Option<PathBuf>);

impl HostLookup for KnownHostsFile {
    fn matches(&self, host_key: &KeyData, pattern: &str) -> bool {
        let text = self
            .0
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .unwrap_or_default();
        KnownHostsLookup::parse(&text).matches(host_key, pattern)
    }
}

pub(crate) fn run(ctx: &mut Context, args: &SshAgentArgs) -> anyhow::Result<()> {
    let vault = ctx.unlock()?;
    let items = ssh_items(&vault);
    for (title, entry) in &items {
        if let Err(e) = entry {
            eprintln!("warning: {title:?} not served: {e}");
        }
    }
    eprintln!(
        "serving {} SSH key(s)",
        items.iter().filter(|(_, e)| e.is_ok()).count()
    );
    let known_hosts = std::env::var_os("HOME").map(|h| Path::new(&h).join(".ssh/known_hosts"));
    let agent = SshAgent::new(
        VaultKeys(Mutex::new(Some(vault))),
        TerminalApprover(Mutex::new(())),
        KnownHostsFile(known_hosts),
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .context("cannot start runtime")?;
    serve(&runtime, args.socket.as_deref(), agent)
}

#[cfg(unix)]
fn serve<K: Keys, A: Approver, H: HostLookup>(
    runtime: &tokio::runtime::Runtime,
    socket: Option<&Path>,
    agent: SshAgent<K, A, H>,
) -> anyhow::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::PermissionsExt;

    let path = if let Some(path) = socket {
        path.to_path_buf()
    } else {
        // Random name: a predictable one in a shared /tmp can be taken first by another user.
        let dir = tempfile::Builder::new()
            .prefix("rs-pass-agent-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .context("cannot create socket directory")?
            .keep();
        dir.join("agent.sock")
    };
    runtime.block_on(async {
        let listener = bind_agent(&path)
            .await
            .with_context(|| format!("cannot listen on {}", path.display()))?;
        // Owner only, whatever the umask or the --socket directory allows.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("cannot restrict {}", path.display()))?;
        let mut line = b"SSH_AUTH_SOCK='".to_vec();
        for &byte in path.as_os_str().as_encoded_bytes() {
            if byte == b'\'' {
                line.extend_from_slice(br"'\''");
            } else {
                line.push(byte);
            }
        }
        line.extend_from_slice(b"'; export SSH_AUTH_SOCK;\n");
        std::io::stdout().lock().write_all(&line)?;
        rs_pass_ssh_agent::serve_unix(listener, agent)
            .await
            .context("agent stopped")
    })
}

#[cfg(unix)]
async fn bind_agent(path: &Path) -> anyhow::Result<tokio::net::UnixListener> {
    use std::io::ErrorKind;
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    use tokio::net::{UnixListener, UnixStream};

    // Serialize competing starts, including the gap between bind and listen.
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let directory = std::fs::File::open(parent)?;
    directory
        .try_lock()
        .context("cannot lock socket directory")?;
    let occupied = match UnixListener::bind(path) {
        Ok(listener) => return Ok(listener),
        Err(e) if e.kind() == ErrorKind::AddrInUse => e,
        Err(e) => return Err(e.into()),
    };
    let before = std::fs::symlink_metadata(path)?;
    if !before.file_type().is_socket()
        || !matches!(UnixStream::connect(path).await, Err(e) if e.kind() == ErrorKind::ConnectionRefused)
    {
        return Err(occupied.into());
    }
    let current = std::fs::symlink_metadata(path)?;
    if (before.dev(), before.ino()) != (current.dev(), current.ino()) {
        return Err(occupied.into());
    }
    std::fs::remove_file(path).context("cannot remove stale socket")?;
    Ok(UnixListener::bind(path)?)
}

#[cfg(windows)]
fn serve<K: Keys, A: Approver, H: HostLookup>(
    runtime: &tokio::runtime::Runtime,
    socket: Option<&Path>,
    agent: SshAgent<K, A, H>,
) -> anyhow::Result<()> {
    let pipe = socket.map_or_else(
        || r"\\.\pipe\openssh-ssh-agent".to_owned(),
        |p| p.display().to_string(),
    );
    runtime.block_on(async {
        let serving = announce_pipe(
            &pipe,
            rs_pass_ssh_agent::bind_pipe(&pipe, agent),
            std::io::stdout().lock(),
        )?;
        serving.await.context("agent stopped")
    })
}

#[cfg(any(windows, test))]
fn announce_pipe<T>(
    pipe: &str,
    bound: std::io::Result<T>,
    mut stdout: impl std::io::Write,
) -> anyhow::Result<T> {
    let serving = bound.with_context(|| format!("cannot listen on {pipe}"))?;
    writeln!(stdout, "serving on {pipe}")?;
    stdout.flush()?;
    Ok(serving)
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_a_bound_named_pipe_announces_readiness() -> anyhow::Result<()> {
        let name = r"\\.\pipe\rs-pass-fixture";
        let mut first = std::io::BufWriter::new(Vec::new());
        super::announce_pipe(name, Ok(()), &mut first)?;
        assert_eq!(first.get_ref(), format!("serving on {name}\n").as_bytes());
        let mut second = Vec::new();
        let busy = Err::<(), _>(std::io::ErrorKind::AddrInUse.into());
        assert!(super::announce_pipe(name, busy, &mut second).is_err());
        assert_eq!(second, [] as [u8; 0]);
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn reclaims_only_a_stale_socket() -> anyhow::Result<()> {
        use super::bind_agent;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("agent.sock");
        std::fs::write(&path, "occupied")?;
        assert!(bind_agent(&path).await.is_err());
        assert_eq!(std::fs::read(&path)?, b"occupied");
        std::fs::remove_file(&path)?;
        drop(std::os::unix::net::UnixListener::bind(&path)?);
        let listener = bind_agent(&path).await?;
        let _client = tokio::net::UnixStream::connect(&path).await?;
        listener.accept().await?;
        Ok(())
    }
}
