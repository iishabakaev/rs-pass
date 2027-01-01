//! Local socket between native host and desktop: Unix domain socket or Windows named pipe.

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use interprocess::local_socket::prelude::*;
use interprocess::local_socket::{GenericFilePath, ListenerOptions, Name};

use crate::{BridgeKey, Peer, Result, accept_handshake};

/// Longest Unix socket path that fits `sockaddr_un.sun_path` everywhere (macOS: 104 bytes with
/// the terminating NUL).
#[cfg(not(windows))]
const MAX_SOCKET_PATH: usize = 103;

/// Unix: `<data_dir>/bridge.sock`, or `rs-pass-<hash of data_dir>.sock` in the per-user
/// runtime directory when that path is too long for a socket. Windows:
/// `\\.\pipe\rs-pass-bridge-<user>` (`data_dir` unused).
#[must_use]
pub fn socket_path(data_dir: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let _ = data_dir;
        let user: String = std::env::var("USERNAME")
            .unwrap_or_default()
            .chars()
            .map(|c| {
                if c.is_alphanumeric() || "-_.".contains(c) {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        PathBuf::from(format!(r"\\.\pipe\rs-pass-bridge-{user}"))
    }
    #[cfg(not(windows))]
    {
        let in_data = data_dir.join("bridge.sock");
        if in_data.as_os_str().len() <= MAX_SOCKET_PATH {
            return in_data;
        }
        runtime_dir().join(format!("rs-pass-{}.sock", short_hash(data_dir)))
    }
}

/// Per-user directory for the socket: `$XDG_RUNTIME_DIR` (Linux, 0700), `$TMPDIR` (macOS:
/// per-user `/var/folders/…`), else `/tmp`. Another user's file there makes `listen` fail; a
/// process squatting the name fails the key handshake.
#[cfg(not(windows))]
fn runtime_dir() -> PathBuf {
    std::env::var_os("XDG_RUNTIME_DIR")
        .or_else(|| std::env::var_os("TMPDIR"))
        .map_or_else(|| PathBuf::from("/tmp"), PathBuf::from)
}

/// 16 hex digits of SHA-256: one socket per data dir.
#[cfg(not(windows))]
fn short_hash(data_dir: &Path) -> String {
    use sha2::{Digest, Sha256};
    use std::fmt::Write as _;
    let digest = Sha256::digest(data_dir.as_os_str().as_encoded_bytes());
    digest[..8].iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// Desktop side. Unix: creates `data_dir` (0700) if missing, replaces a stale socket, socket 0600.
///
/// # Errors
/// I/O failure; `AddrInUse` when another server is listening.
pub fn listen(data_dir: &Path) -> Result<Listener> {
    bind(data_dir)
        .inspect(|_| tracing::debug!("bridge listener ready"))
        .inspect_err(|error| crate::connection_log::failed("listen", error))
}

fn bind(data_dir: &Path) -> Result<Listener> {
    let path = socket_path(data_dir);
    #[cfg(unix)]
    {
        crate::key::create_private_dir(data_dir)?;
        if LocalSocketStream::connect(name(&path)?).is_ok() {
            return Err(io::Error::new(io::ErrorKind::AddrInUse, "bridge already running").into());
        }
        match std::fs::remove_file(&path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
    }
    let listener = ListenerOptions::new().name(name(&path)?).create_sync()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(Listener(listener))
}

/// Host side.
///
/// # Errors
/// I/O failure, e.g. `NotFound`/`ConnectionRefused` while the desktop is not running.
pub fn connect(data_dir: &Path) -> Result<Stream> {
    name(&socket_path(data_dir))
        .and_then(LocalSocketStream::connect)
        .map(Stream)
        .map_err(crate::Error::from)
        .inspect(|_| tracing::debug!("bridge connection opened"))
        .inspect_err(|error| {
            tracing::debug!(
                operation = "connect",
                cause = crate::connection_log::cause(error),
                "bridge connection unavailable"
            );
        })
}

fn name(path: &Path) -> io::Result<Name<'_>> {
    path.to_fs_name::<GenericFilePath>()
}

/// Blocking listener; removes the Unix socket file on drop.
#[derive(Debug)]
pub struct Listener(LocalSocketListener);

impl Listener {
    /// Blocks until a host connects.
    ///
    /// # Errors
    /// I/O failure.
    pub fn accept(&self) -> Result<Stream> {
        self.0
            .accept()
            .map(Stream)
            .map_err(crate::Error::from)
            .inspect(|_| tracing::debug!("bridge connection accepted"))
            .inspect_err(|error| crate::connection_log::failed("accept", error))
    }
}

/// Blocking connection. `&Stream` reads and writes too, so one reader thread and one writer can
/// share it (e.g. through `Arc`).
#[derive(Debug)]
pub struct Stream(LocalSocketStream);

impl Drop for Stream {
    fn drop(&mut self) {
        tracing::debug!("bridge connection closed");
    }
}

impl Stream {
    /// Read timeout, e.g. to bound the handshake. No-op on Windows: named pipes have none.
    ///
    /// # Errors
    /// I/O failure.
    pub fn set_recv_timeout(&self, timeout: Option<Duration>) -> Result<()> {
        let result = match self.0.set_recv_timeout(timeout) {
            Err(e) if cfg!(windows) && e.kind() == io::ErrorKind::Unsupported => Ok(()),
            other => other.map_err(crate::Error::from),
        };
        result.inspect_err(|error| crate::connection_log::failed("timeout", error))
    }

    /// Server side of the handshake ([`accept_handshake`]), bounded by `timeout` so a client
    /// that connects and stays silent cannot hold the connection open.
    ///
    /// # Errors
    /// As [`accept_handshake`]; I/O `WouldBlock`/`TimedOut` after `timeout`.
    pub fn authenticate(&mut self, key: &BridgeKey, timeout: Duration) -> Result<Peer> {
        self.set_recv_timeout(Some(timeout))?;
        let peer = accept_handshake(self, key)?;
        self.set_recv_timeout(None)?;
        Ok(peer)
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl Read for &Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (&self.0).read(buf)
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl Write for &Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        (&self.0).write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        (&self.0).flush()
    }
}

#[cfg(all(test, unix))]
mod tests {
    #[test]
    fn long_data_dirs_put_the_socket_in_the_runtime_dir() {
        let short = std::path::Path::new("/tmp/d");
        assert_eq!(super::socket_path(short), short.join("bridge.sock"));
        let long = std::path::PathBuf::from(format!("/tmp/{}", "x".repeat(120)));
        let path = super::socket_path(&long);
        assert!(path.as_os_str().len() < 120, "{}", path.display());
        assert_ne!(path, super::socket_path(&long.join("other")));
        assert_eq!(path, super::socket_path(&long));
    }

    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;
    use std::thread;

    use super::*;
    use crate::{
        BridgeKey, Browser, Error, accept_handshake, client_handshake, key_path, read_frame,
        write_frame,
    };

    #[test]
    fn silent_client_times_out_in_the_handshake() -> Result<()> {
        let tmp = short_tempdir()?;
        let key = BridgeKey::load_or_create(&key_path(tmp.path()))?;
        let listener = listen(tmp.path())?;
        let _silent = connect(tmp.path())?;
        let mut stream = listener.accept()?;
        let started = std::time::Instant::now();
        let result = stream.authenticate(&key, Duration::from_millis(200));
        assert!(matches!(result, Err(Error::Io(_))));
        assert!(started.elapsed() < Duration::from_secs(5));
        Ok(())
    }

    /// macOS limits socket paths to 104 bytes; long `TMPDIR`s overflow it.
    fn short_tempdir() -> io::Result<tempfile::TempDir> {
        tempfile::Builder::new().prefix("rsp").tempdir_in("/tmp")
    }

    #[test]
    fn host_connects_authenticates_and_relays() -> Result<()> {
        let tmp = short_tempdir()?;
        let data_dir = tmp.path().join("data");
        let key = BridgeKey::load_or_create(&key_path(&data_dir))?;
        let listener = listen(&data_dir)?;
        let mode = std::fs::metadata(socket_path(&data_dir))?
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);

        let dir = data_dir.clone();
        let host = thread::spawn(move || -> Result<Vec<u8>> {
            let mut stream = connect(&dir)?;
            client_handshake(
                &mut stream,
                &BridgeKey::load(&key_path(&dir))?,
                "moz",
                Browser::Firefox,
            )?;
            write_frame(&mut stream, br#"{"id":1,"method":"status"}"#)?;
            read_frame(&mut stream)?.ok_or(Error::Truncated)
        });
        let stream = Arc::new(listener.accept()?);
        let peer = accept_handshake(&mut &*stream, &key)?;
        assert_eq!(peer.browser, Browser::Firefox);
        let request = read_frame(&mut &*stream)?;
        assert_eq!(
            request.as_deref(),
            Some(&br#"{"id":1,"method":"status"}"#[..])
        );
        write_frame(&mut &*stream, b"{}")?;
        assert_eq!(host.join().expect("host thread")?, b"{}");
        Ok(())
    }

    #[test]
    fn second_listener_is_refused_while_first_runs() -> Result<()> {
        let tmp = short_tempdir()?;
        let _first = listen(tmp.path())?;
        let err = listen(tmp.path()).unwrap_err();
        assert!(matches!(err, Error::Io(e) if e.kind() == io::ErrorKind::AddrInUse));
        Ok(())
    }

    #[test]
    fn stale_socket_is_replaced() -> Result<()> {
        let tmp = short_tempdir()?;
        drop(std::os::unix::net::UnixListener::bind(socket_path(
            tmp.path(),
        ))?);
        assert!(socket_path(tmp.path()).exists());
        let _listener = listen(tmp.path())?;
        connect(tmp.path())?;
        Ok(())
    }

    #[test]
    fn connect_without_server_fails() -> Result<()> {
        let tmp = short_tempdir()?;
        assert!(connect(tmp.path()).is_err());
        Ok(())
    }
}
