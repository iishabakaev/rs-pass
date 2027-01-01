//! Unlock session agent process: holds the KEK and Secret Key in locked memory and hands them
//! to `rs-pass` processes of this user until `lock`, the idle timeout or a secret-access limit.

use std::io::{Read as _, Write as _};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use rs_pass_bridge::{Call, ErrorCode, Response, read_frame, write_frame};
use rs_pass_crypto::Kek;
use rs_pass_model::ItemId;
use rs_pass_vault::guard::{SecretGuard, Verdict};
use secrecy::{ExposeSecret as _, SecretBox, SecretString};
use tokio::net::UnixStream;
use zeroize::Zeroizing;

use super::agent::{self, CODE, KEYS, LOCK, MCP, OK, REFUSED, REVEAL};
use super::mcp::SessionPolicy;

/// Keys in memory that is never swapped out. Fields drop in order: secrets are zeroized
/// before their pages are unlocked.
struct Held {
    kek: SecretBox<[u8; 32]>,
    secret_key: SecretString,
    _locks: [region::LockGuard; 2],
}

impl std::fmt::Debug for Held {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Held(..)")
    }
}

impl Held {
    fn read(input: &mut impl std::io::Read) -> anyhow::Result<Self> {
        let (raw, secret_key) = agent::read_raw_keys(input)?;
        let kek = SecretBox::init_with_mut(|k: &mut [u8; 32]| k.copy_from_slice(raw.as_slice()));
        drop(raw);
        let text = secret_key.expose_secret();
        let locks = [
            region::lock(kek.expose_secret().as_ptr(), 32),
            region::lock(text.as_ptr(), text.len()),
        ];
        let [Ok(a), Ok(b)] = locks else {
            anyhow::bail!("cannot lock memory for the keys (mlock)");
        };
        Ok(Self {
            kek,
            secret_key,
            _locks: [a, b],
        })
    }

    fn write(&self, out: &mut impl std::io::Write) -> std::io::Result<()> {
        out.write_all(self.kek.expose_secret())?;
        let text = self.secret_key.expose_secret().as_bytes();
        out.write_all(&[u8::try_from(text.len()).unwrap_or(u8::MAX)])?;
        out.write_all(text)
    }
}

/// Who may take the keys: same user (socket owner) and the same `rs-pass` executable.
#[derive(Debug)]
struct Allowed {
    uid: u32,
    exe: PathBuf,
}

impl Allowed {
    fn admits(&self, stream: &UnixStream) -> bool {
        let Ok(cred) = stream.peer_cred() else {
            return false;
        };
        let exe = cred
            .pid()
            .and_then(|pid| rs_pass_ssh_agent::Peer::lookup(pid).exe)
            .and_then(|exe| std::fs::canonicalize(exe).ok());
        cred.uid() == self.uid && exe.as_deref() == Some(self.exe.as_path())
    }
}

/// Agent entry (`rs-pass unlock` spawns it): hardened before the keys come from stdin, `ok`
/// or the error as one line on stdout once listening, then serves until the session ends.
pub(crate) fn run(socket: &Path, idle: Option<Duration>) -> anyhow::Result<()> {
    let mut stdout = std::io::stdout();
    let started = super::harden::harden().and_then(|()| {
        let mut input = std::io::stdin().lock();
        let held = Held::read(&mut input)?;
        let policy: Option<SessionPolicy> = read_frame(&mut input)?
            .map(|bytes| serde_json::from_slice(&bytes))
            .transpose()
            .context("invalid session policy")?;
        let listener = bind(socket)?;
        Ok((held, listener, policy))
    });
    let (held, listener, policy) = match started {
        Ok(started) => started,
        Err(e) => {
            let _ = writeln!(stdout, "{e:#}");
            return Err(e);
        }
    };
    let _ = writeln!(stdout, "ok");
    let own = std::fs::metadata(socket)?.ino();
    let result = serve(&held, listener, socket, idle, policy.as_ref());
    remove_own(socket, own);
    result
}

/// Removes the socket unless a newer agent already replaced it.
fn remove_own(socket: &Path, ino: u64) {
    if std::fs::metadata(socket).is_ok_and(|m| m.ino() == ino) {
        let _ = std::fs::remove_file(socket);
    }
}

fn bind(socket: &Path) -> anyhow::Result<std::os::unix::net::UnixListener> {
    let dir = socket.parent().context("socket path has no directory")?;
    std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
        .with_context(|| format!("cannot restrict {}", dir.display()))?;
    // A stale socket of an agent that died; a live one was asked to lock first.
    let _ = std::fs::remove_file(socket);
    let listener = std::os::unix::net::UnixListener::bind(socket)
        .with_context(|| format!("cannot listen on {}", socket.display()))?;
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("cannot restrict {}", socket.display()))?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

fn serve(
    held: &Held,
    listener: std::os::unix::net::UnixListener,
    socket: &Path,
    idle: Option<Duration>,
    policy: Option<&SessionPolicy>,
) -> anyhow::Result<()> {
    let meta = std::fs::metadata(socket)?;
    let allowed = Allowed {
        uid: meta.uid(),
        exe: std::fs::canonicalize(std::env::current_exe()?)?,
    };
    let guard = SecretGuard::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .context("cannot start runtime")?;
    runtime.block_on(async {
        let listener = tokio::net::UnixListener::from_std(listener)?;
        // Only requests of admitted processes keep the session alive.
        let mut deadline = idle.map(|idle| tokio::time::Instant::now() + idle);
        loop {
            let accepted = match deadline {
                Some(at) => match tokio::time::timeout_at(at, listener.accept()).await {
                    Ok(accepted) => accepted,
                    Err(_) => return Ok(()),
                },
                None => listener.accept().await,
            };
            let Ok((stream, _)) = accepted else {
                continue;
            };
            let admitted = allowed.admits(&stream);
            // Blocking from here: one short request per connection, bounded by timeouts.
            let mut stream = stream.into_std()?;
            stream.set_nonblocking(false)?;
            stream.set_read_timeout(Some(Duration::from_secs(5)))?;
            stream.set_write_timeout(Some(Duration::from_secs(5)))?;
            let mut op = [0u8];
            if stream.read_exact(&mut op).is_err() {
                continue;
            }
            if op[0] == MCP && admitted {
                let end = mcp_answer(held, &guard, policy, &mut stream, || {
                    remove_own(socket, meta.ino());
                });
                match end {
                    Ok(McpActivity::Lock) => return Ok(()),
                    Ok(McpActivity::Used) => {
                        deadline = idle.map(|d| tokio::time::Instant::now() + d);
                    }
                    _ => {}
                }
                continue;
            }
            if admitted && let Some(idle) = idle {
                deadline = Some(tokio::time::Instant::now() + idle);
            }
            let Ok((reply, end)) = answer(held, &guard, admitted, op[0], &mut stream) else {
                continue;
            };
            if end {
                // Gone before the client hears back, so its next command finds no session.
                remove_own(socket, meta.ino());
                let _ = stream.write_all(&reply);
                return Ok(());
            }
            let _ = stream.write_all(&reply);
        }
    })
}

/// Reads one request; the reply and whether the session ends. A read error drops only this
/// connection.
fn answer(
    held: &Held,
    guard: &SecretGuard,
    admitted: bool,
    op: u8,
    stream: &mut std::os::unix::net::UnixStream,
) -> std::io::Result<(Zeroizing<Vec<u8>>, bool)> {
    let status = |status: u8| Zeroizing::new(vec![status]);
    Ok(match op {
        LOCK => (status(OK), true),
        KEYS if admitted => {
            // Sized for the longest Secret Key text: a growing buffer would leave copies.
            let mut reply = Zeroizing::new(Vec::with_capacity(1 + 32 + 1 + usize::from(u8::MAX)));
            reply.push(OK);
            held.write(&mut *reply)?;
            (reply, false)
        }
        op @ (REVEAL | CODE) if admitted => {
            let mut id = [0u8; 16];
            stream.read_exact(&mut id)?;
            let item = ItemId::from_bytes(id);
            let verdict = if op == CODE {
                guard.check_session(item)
            } else {
                guard.check(item, Instant::now())
            };
            if verdict == Verdict::Allow {
                (status(OK), false)
            } else {
                (status(REFUSED), true)
            }
        }
        _ => (status(REFUSED), false),
    })
}

enum McpActivity {
    Used,
    Refused,
    Lock,
}

fn mcp_answer(
    held: &Held,
    guard: &SecretGuard,
    policy: Option<&SessionPolicy>,
    stream: &mut std::os::unix::net::UnixStream,
    end_session: impl FnOnce(),
) -> anyhow::Result<McpActivity> {
    let bytes = read_frame(stream)?.context("missing MCP request")?;
    let call: Call = serde_json::from_slice(&bytes)?;
    let result = policy.ok_or(ErrorCode::AgentsOff).and_then(|policy| {
        let bytes = Zeroizing::new(*held.kek.expose_secret());
        policy.answer(&Kek::from_bytes(&bytes), guard, call)
    });
    match result {
        Ok(reply) => {
            stream.write_all(&reply)?;
            Ok(McpActivity::Used)
        }
        Err(code) => {
            let locked = code == ErrorCode::Locked;
            if locked {
                end_session();
            }
            let error = serde_json::to_vec(&Response::error(0, code))?;
            let _ = write_frame(stream, &error);
            Ok(if locked {
                McpActivity::Lock
            } else {
                McpActivity::Refused
            })
        }
    }
}
