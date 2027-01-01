//! Where OpenSSH reaches the agent: a Unix socket in the app data dir, or the OpenSSH for
//! Windows named pipe.

use std::path::Path;

use rs_pass_ssh_agent::{Approver, HostLookup, Keys, SshAgent};
use tauri::async_runtime::JoinHandle;

#[cfg(unix)]
#[derive(Debug)]
pub(crate) struct Endpoint {
    path: std::path::PathBuf,
}

#[cfg(unix)]
impl Endpoint {
    /// `<data>/ssh-agent/agent.sock`; the directory is owner-only.
    pub(crate) fn new(data: &Path) -> Self {
        Self {
            path: data.join("ssh-agent").join("agent.sock"),
        }
    }

    pub(crate) fn display(&self) -> String {
        self.path.display().to_string()
    }

    /// POSIX shell line (also fish), single-quoted: data dirs contain spaces on macOS.
    #[expect(clippy::unnecessary_wraps, reason = "`None` on Windows")]
    pub(crate) fn env_line(&self) -> Option<String> {
        let quoted = self.display().replace('\'', r"'\''");
        Some(format!("export SSH_AUTH_SOCK='{quoted}'"))
    }

    /// Binds now (errors reach the caller), serves on the Tauri runtime.
    pub(crate) fn serve<K: Keys, A: Approver, H: HostLookup>(
        &self,
        agent: SshAgent<K, A, H>,
    ) -> std::io::Result<JoinHandle<()>> {
        use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};

        let dir = self.path.parent().unwrap_or(Path::new("."));
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        self.remove_stale()?;
        let listener = std::os::unix::net::UnixListener::bind(&self.path)?;
        std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;
        Ok(tauri::async_runtime::spawn(async move {
            let failed = match tokio::net::UnixListener::from_std(listener) {
                Ok(listener) => rs_pass_ssh_agent::serve_unix(listener, agent)
                    .await
                    .is_err(),
                Err(_) => true,
            };
            if failed {
                super::log_failure("LISTEN");
            }
        }))
    }

    /// Socket left by a crash; a live agent on it is an error, never replaced.
    fn remove_stale(&self) -> std::io::Result<()> {
        use std::os::unix::fs::FileTypeExt as _;

        let is_socket =
            std::fs::symlink_metadata(&self.path).is_ok_and(|m| m.file_type().is_socket());
        if !is_socket {
            return Ok(());
        }
        if std::os::unix::net::UnixStream::connect(&self.path).is_ok() {
            return Err(std::io::ErrorKind::AddrInUse.into());
        }
        std::fs::remove_file(&self.path)
    }

    pub(crate) fn cleanup(&self) {
        if let Err(e) = std::fs::remove_file(&self.path)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            super::log_failure("REMOVE");
        }
    }
}

#[cfg(windows)]
const PIPE: &str = r"\\.\pipe\openssh-ssh-agent";

#[cfg(windows)]
#[derive(Debug)]
pub(crate) struct Endpoint;

#[cfg(windows)]
#[expect(
    clippy::unused_self,
    reason = "The shared endpoint interface uses a per-instance socket path on Unix"
)]
impl Endpoint {
    pub(crate) fn new(_data: &Path) -> Self {
        Self
    }

    pub(crate) fn display(&self) -> String {
        PIPE.to_owned()
    }

    /// OpenSSH for Windows uses the pipe without configuration.
    pub(crate) fn env_line(&self) -> Option<String> {
        None
    }

    /// Pipe errors (e.g. the Windows OpenSSH agent service holds it) are logged.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "The Unix endpoint can fail before it spawns the listener"
    )]
    pub(crate) fn serve<K: Keys, A: Approver, H: HostLookup>(
        &self,
        agent: SshAgent<K, A, H>,
    ) -> std::io::Result<JoinHandle<()>> {
        Ok(tauri::async_runtime::spawn(async move {
            if rs_pass_ssh_agent::serve_pipe(PIPE, agent).await.is_err() {
                super::log_failure("LISTEN");
            }
        }))
    }

    pub(crate) fn cleanup(&self) {}
}

#[cfg(all(test, unix))]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::os::unix::fs::PermissionsExt as _;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::time::Duration;

    use rs_pass_model::ItemId;
    use rs_pass_ssh_agent::{Approval, ApprovalRequest, KeyEntry, KeyError, KnownHostsLookup};

    use super::*;

    struct NoKeys;

    impl Keys for NoKeys {
        fn list(&self) -> Vec<KeyEntry> {
            Vec::new()
        }

        fn private_key(&self, _: ItemId) -> Result<ssh_key::PrivateKey, KeyError> {
            Err(KeyError::NotFound)
        }
    }

    struct DenyAll;

    impl Approver for DenyAll {
        fn approve(&self, _: &ApprovalRequest) -> Approval {
            Approval::Deny
        }
    }

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).expect("meta").permissions().mode() & 0o777
    }

    /// `SSH_AGENTC_REQUEST_IDENTITIES` → `SSH_AGENT_IDENTITIES_ANSWER` with 0 keys.
    fn list_identities(path: &Path) -> Vec<u8> {
        let mut stream = UnixStream::connect(path).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        stream.write_all(&[0, 0, 0, 1, 11]).expect("request");
        let mut answer = [0u8; 9];
        stream.read_exact(&mut answer).expect("answer");
        answer.to_vec()
    }

    #[test]
    fn socket_replaces_stale_serves_owner_only_and_is_removed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let endpoint = Endpoint::new(dir.path());
        std::fs::create_dir(dir.path().join("ssh-agent")).expect("dir");
        drop(UnixListener::bind(&endpoint.path).expect("stale socket"));

        let agent = SshAgent::new(NoKeys, DenyAll, KnownHostsLookup::default());
        let task = endpoint.serve(agent.clone()).expect("serve");
        assert_eq!(mode(&endpoint.path), 0o600);
        assert_eq!(mode(endpoint.path.parent().expect("dir")), 0o700);
        assert_eq!(
            list_identities(&endpoint.path),
            [0, 0, 0, 5, 12, 0, 0, 0, 0]
        );

        let second = endpoint.serve(agent).map(|_| ()).unwrap_err();
        assert_eq!(second.kind(), std::io::ErrorKind::AddrInUse);

        task.abort();
        endpoint.cleanup();
        assert!(!endpoint.path.exists());
    }

    #[test]
    fn env_line_quotes_path() {
        let endpoint = Endpoint::new(Path::new("/Users/a b/it's"));
        assert_eq!(
            endpoint.env_line().as_deref(),
            Some(r"export SSH_AUTH_SOCK='/Users/a b/it'\''s/ssh-agent/agent.sock'")
        );
    }
}
