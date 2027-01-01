//! Sync transports (`docs/tech/sync.md`): shared folder (M4; iCloud Drive: [`icloud`]) and sync
//! server (M7).
//! Blocking; callers run them off the UI thread and outside async runtimes.

#[cfg(any(target_os = "android", test))]
pub mod document_tree;
mod folder;
mod folder_log;
pub mod icloud;
mod server;
mod server_log;
mod transport;
mod watch;

pub use folder::FolderTransport;
pub use server::{AccountLookup, Login, ServerTransport, ShareLink};
pub use transport::{Pulled, Transport};
pub use watch::FolderWatch;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// File system error; message names the operation, never file contents.
    #[error("{op} failed: {source}")]
    Io {
        op: &'static str,
        #[source]
        source: std::io::Error,
    },
    /// Own log on disk is ahead of the caller's cursor: another process wrote it.
    #[error("own device log changed underneath (seq {on_disk}, expected {expected})")]
    Diverged { on_disk: u64, expected: u64 },
    /// `vault.join` already exists with different content.
    #[error("vault.join already exists")]
    JoinExists,
    /// The folder's metadata or enrolled log inventory changed before reclamation.
    #[error("folder checkpoint metadata or device inventory changed during reclamation")]
    RetentionChanged,
    /// Not an `https://` URL (plain `http://` is allowed for loopback only), or has a
    /// query or fragment.
    #[error("unusable server URL (https required)")]
    ServerUrl,
    #[error("invalid share invitation or link")]
    ShareLink,
    #[error("cannot set up TLS")]
    TlsSetup,
    /// Network error; `reason` never contains URLs or bodies.
    #[error("{op} failed: {reason}")]
    Http { op: &'static str, reason: String },
    /// Server refused the login or the session expired twice in a row.
    #[error("server refused this device's login")]
    Unauthorized,
    /// Server reports this device as revoked.
    #[error("server reports this device as revoked")]
    Revoked,
    /// Server's head of the own log differs from the expected cursor.
    #[error("own device log on the server is at seq {}", .0.seq)]
    ServerDiverged(rs_pass_sync_proto::Cursor),
    #[error("server refused {op}: {} (HTTP {status})", code.map_or("unexpected response", |c| c.as_str()))]
    Server {
        op: &'static str,
        status: u16,
        code: Option<rs_pass_sync_proto::server::ErrorCode>,
    },
    /// P2P peer unreachable or answered badly; `reason` never contains frames or keys.
    #[error("{op} failed: {reason}")]
    Peer { op: &'static str, reason: String },
    /// Message names the failure only: notify's own appends the watched paths.
    #[error("watcher: {}", watch_reason(.0))]
    Watch(#[from] notify::Error),
    #[error(transparent)]
    Proto(#[from] rs_pass_sync_proto::Error),
}

pub type Result<T, E = Error> = core::result::Result<T, E>;

fn watch_reason(error: &notify::Error) -> String {
    match &error.kind {
        notify::ErrorKind::Io(e) => e.to_string(),
        notify::ErrorKind::PathNotFound => "path not found".to_owned(),
        notify::ErrorKind::WatchNotFound => "watch not found".to_owned(),
        notify::ErrorKind::MaxFilesWatch => "OS file watch limit reached".to_owned(),
        notify::ErrorKind::Generic(_) | notify::ErrorKind::InvalidConfig(_) => {
            "watcher error".to_owned()
        }
    }
}

pub(crate) fn io(op: &'static str) -> impl FnOnce(std::io::Error) -> Error {
    move |source| Error::Io { op, source }
}
