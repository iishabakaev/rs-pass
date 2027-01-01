//! SSH agent over vault `ssh_key` items (`docs/product/ssh.md`): host rules from
//! `session-bind@openssh.com` + `known_hosts`, per-signature approval through [`Approver`].
//! Ed25519 and ECDSA only; RSA and DSA keys are never listed or used.

mod approval;
mod hosts;
mod keys;
mod peer;
mod session;

pub use approval::{Approval, ApprovalRequest, Approver};
pub use hosts::{HostLookup, KnownHostsLookup};
pub use keys::{
    GeneratedKey, KeyEntry, KeyError, Keys, entry_for, entry_from_public, generate_ed25519,
    private_key_for, supported,
};
pub use peer::Peer;
pub use session::SshAgent;

/// Serve `agent` on a Unix socket until the listener fails.
///
/// # Errors
/// Socket accept errors.
#[cfg(unix)]
pub async fn serve_unix<K: Keys, A: Approver, H: HostLookup>(
    listener: tokio::net::UnixListener,
    agent: SshAgent<K, A, H>,
) -> Result<(), ssh_agent_lib::error::AgentError> {
    ssh_agent_lib::agent::listen(listener, agent).await
}

/// Serve `agent` on a Windows named pipe (OpenSSH for Windows: `\\.\pipe\openssh-ssh-agent`).
///
/// # Errors
/// Pipe creation or accept errors.
#[cfg(windows)]
pub async fn serve_pipe<K: Keys, A: Approver, H: HostLookup>(
    pipe: &str,
    agent: SshAgent<K, A, H>,
) -> Result<(), ssh_agent_lib::error::AgentError> {
    bind_pipe(pipe, agent)?.await
}

/// Bind the first instance now, so the caller can announce readiness before awaiting clients.
/// Call inside a Tokio runtime with I/O enabled.
///
/// # Errors
/// Returns a pipe creation error immediately. The future reports accept errors.
#[cfg(windows)]
pub fn bind_pipe<K: Keys, A: Approver, H: HostLookup>(
    pipe: &str,
    agent: SshAgent<K, A, H>,
) -> std::io::Result<impl Future<Output = Result<(), ssh_agent_lib::error::AgentError>>> {
    let listener = ssh_agent_lib::agent::NamedPipeListener::bind(pipe)?;
    Ok(ssh_agent_lib::agent::listen(listener, agent))
}
