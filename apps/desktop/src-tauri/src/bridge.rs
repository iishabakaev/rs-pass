//! Bridge server for the browser extension (`docs/tech/browser-extension.md`): accepts the
//! native host on a local socket, checks its key proof, answers requests per connection.

mod agent;
pub(crate) mod diagnostics;
mod handlers;
mod logins;
mod passkeys;

use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::thread;
use std::time::Duration;

use rs_pass_bridge::{
    BridgeKey, Call, ErrorCode, Event, EventKind, Peer, Request, Response, Stream, SyncSummary,
    key_path, listen, read_frame, write_frame,
};
use tauri::{AppHandle, Manager};
use zeroize::Zeroizing;

use crate::error::ErrorCode as AppCode;
use crate::state::Session;

/// A connection that has not finished the handshake by then is dropped.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// How long an AI agent request waits for the user to unlock the app.
const UNLOCK_WAIT: Duration = Duration::from_mins(2);

/// Polls `done` until true or `timeout`; each request runs on its own thread.
fn wait_until(timeout: Duration, mut done: impl FnMut() -> bool) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    while !done() {
        if std::time::Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(250));
    }
    true
}

/// Open host connections, for pushing lock/unlock events.
#[derive(Debug, Default)]
pub struct Connections(Mutex<Vec<Weak<Conn>>>);

#[derive(Debug)]
struct Conn {
    stream: Stream,
    /// Replies come from per-request threads; frames must not interleave.
    write: Mutex<()>,
    peer: Peer,
}

impl Conn {
    fn send(&self, frame: &[u8]) -> io::Result<()> {
        let _guard = self.write.lock().unwrap_or_else(PoisonError::into_inner);
        write_frame(&mut &self.stream, frame).map_err(io::Error::other)
    }
}

/// Tells connected extensions the vault was locked or unlocked.
pub fn broadcast(app: &AppHandle, event: EventKind) {
    let Ok(frame) = serde_json::to_vec(&Event { event }) else {
        return;
    };
    let state = app.state::<Connections>();
    let mut conns = state.0.lock().unwrap_or_else(PoisonError::into_inner);
    conns.retain(|weak| weak.upgrade().is_some_and(|conn| conn.send(&frame).is_ok()));
}

/// The bridge could not start; Settings → Browser extension says so.
static FAILED: AtomicBool = AtomicBool::new(false);

pub fn failed() -> bool {
    FAILED.load(Ordering::Relaxed)
}

/// Listens until the app exits. A failure to listen only disables the extension bridge.
pub fn spawn(app: AppHandle, data_dir: PathBuf) {
    thread::spawn(move || {
        let started = BridgeKey::load_or_create(&key_path(&data_dir))
            .and_then(|key| listen(&data_dir).map(|listener| (key, listener)));
        let Ok((key, listener)) = started else {
            let _ = crate::error::CommandError::with_cause(
                AppCode::Internal,
                rs_pass_diagnostics::Cause::named("BRIDGE", "START"),
            )
            .at(rs_pass_diagnostics::Step::Settings);
            FAILED.store(true, Ordering::Relaxed);
            return;
        };
        let key = Arc::new(key);
        loop {
            let Ok(mut stream) = listener.accept() else {
                continue;
            };
            let (app, key) = (app.clone(), Arc::clone(&key));
            thread::spawn(move || {
                if let Ok(peer) = stream.authenticate(&key, HANDSHAKE_TIMEOUT) {
                    serve(&app, stream, &peer);
                }
            });
        }
    });
}

/// Connection ids, for approvals remembered per AI agent connection.
static NEXT_CONN: AtomicU64 = AtomicU64::new(1);

fn serve(app: &AppHandle, stream: Stream, peer: &Peer) {
    let id = NEXT_CONN.fetch_add(1, Ordering::Relaxed);
    app.state::<Session>().browser_fills.connect(id);
    let conn = Arc::new(Conn {
        stream,
        write: Mutex::new(()),
        peer: peer.clone(),
    });
    app.state::<Connections>()
        .0
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(Arc::downgrade(&conn));
    while let Ok(Some(frame)) = read_frame(&mut &conn.stream) {
        let (app, conn, peer) = (app.clone(), Arc::clone(&conn), peer.clone());
        // One thread per request: pairing waits for the user without blocking `status`.
        thread::spawn(move || {
            let reply = match serde_json::from_slice::<Request>(&frame) {
                Ok(request) => reply(&app, &peer, id, request),
                Err(_) => Request::peek_id(&frame).map_or_else(
                    || Ok(Zeroizing::default()),
                    |id| encode_error(id, ErrorCode::InvalidRequest),
                ),
            };
            if let Ok(bytes) = reply
                && !bytes.is_empty()
            {
                let _ = conn.send(&bytes);
            }
        });
    }
    app.state::<Session>().browser_fills.disconnect(id);
}

/// Only browser hosts receive opaque delivery tickets; agents never receive these events.
fn dispatch_fill(
    app: &AppHandle,
    browser: rs_pass_bridge::Browser,
    ticket: &str,
    url: &str,
    target_frame: Option<&rs_pass_bridge::BrowserFrame>,
) -> bool {
    let mut event = serde_json::json!({"event": "agent_fill", "ticket": ticket, "url": url});
    if let Some(target) = target_frame {
        event["frame"] = serde_json::json!(target);
    }
    let Ok(frame) = serde_json::to_vec(&event) else {
        return false;
    };
    let connections = app.state::<Connections>();
    let mut connections = connections.0.lock().unwrap_or_else(PoisonError::into_inner);
    let mut sent = false;
    connections.retain(|weak| {
        let Some(conn) = weak.upgrade() else {
            return false;
        };
        if conn.peer.browser == browser && conn.send(&frame).is_ok() {
            sent = true;
        }
        true
    });
    sent
}

fn reply(
    app: &AppHandle,
    peer: &Peer,
    conn: u64,
    request: Request,
) -> rs_pass_bridge::Result<Zeroizing<Vec<u8>>> {
    let session = app.state::<Session>();
    let ask = |peer: &Peer, code: &str| {
        let browser = handlers::browser_name(peer.browser);
        #[cfg(feature = "e2e")]
        return crate::e2e::pairing(app, &peer.origin, browser, code);
        #[cfg(not(feature = "e2e"))]
        crate::pairing::ask(app, &peer.origin, browser, code)
    };
    let focus = || {
        if let Some(window) = app.get_webview_window("main") {
            #[cfg(desktop)]
            let _ = window.unminimize();
            let _ = window.set_focus();
        }
    };
    let reauth = || {
        focus();
        let _ = tauri_specta::Event::emit(&crate::commands::vault::ReauthRequired, app);
    };
    let sync_now = || sync_now(app);
    let ask_agent = |ask: &crate::agents::AgentAsk| {
        #[cfg(desktop)]
        return crate::agents::dialog::ask(app, ask);
        #[cfg(mobile)]
        {
            let _ = ask;
            crate::agents::Approval::Deny
        }
    };
    let wait_unlock = || {
        focus();
        wait_until(UNLOCK_WAIT, || session.is_unlocked())
    };
    let lock_app = || crate::autolock::lock(app);
    let ctx = handlers::Ctx {
        session: &session,
        ask_pairing: &ask,
        focus_app: &focus,
        reauth_needed: &reauth,
        sync_now: &sync_now,
        conn,
        ask_agent: &ask_agent,
        wait_unlock: &wait_unlock,
        lock_app: &lock_app,
        dispatch_fill: &|browser, ticket, url, frame| {
            dispatch_fill(app, browser, ticket, url, frame)
        },
    };
    let creates = matches!(
        request.call,
        Call::PasskeyCreate { .. } | Call::PasskeyFrameCreate { .. } | Call::AgentCreate { .. }
    );
    let (reply, login_changed) = handlers::handle_with_changes(&ctx, peer, request);
    if creates || login_changed {
        // The item list in the app shows the saved login or passkey without a reload.
        let changed = crate::sync::SyncUpdated {
            error: None,
            warning: None,
            changed: true,
        };
        let _ = tauri_specta::Event::emit(&changed, app);
        session.sync.request();
    }
    reply
}

/// `sync` call: every attached vault of the account, as one summary.
fn sync_now(app: &AppHandle) -> Result<SyncSummary, ErrorCode> {
    let all = crate::sync::run_now(app).map_err(|e| match e.code {
        AppCode::Locked => ErrorCode::Locked,
        _ => ErrorCode::Internal,
    })?;
    Ok(sync_summary(&all))
}

fn sync_summary(all: &crate::commands::sync::all::SyncAllResult) -> SyncSummary {
    let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
    SyncSummary {
        attached: all.attached,
        pushed: all.total.pushed,
        pulled: all.total.pulled,
        conflicts: count(all.total.conflicts.len()),
        failed: count(all.errors.len()),
        transport_errors: count(all.total.transport_errors.len()),
        device_errors: count(all.total.errors.len()),
    }
}

fn encode_error(id: u64, code: ErrorCode) -> rs_pass_bridge::Result<Zeroizing<Vec<u8>>> {
    Ok(Zeroizing::new(serde_json::to_vec(&Response::error(
        id, code,
    ))?))
}

#[test]
fn sync_summary_keeps_counts_and_reports_each_failure_source() {
    use crate::commands::sync::{SyncDeviceError, SyncTransportError, all::SyncAllResult};
    for (methods, devices) in [(0, 0), (1, 0), (2, 0), (0, 1)] {
        let mut all = SyncAllResult {
            attached: 1,
            ..SyncAllResult::default()
        };
        all.total.pulled = 4;
        all.total.pushed = 3;
        for transport in ["folder", "server"].into_iter().take(methods) {
            all.total.transport_errors.push(SyncTransportError {
                transport: transport.to_owned(),
                error: AppCode::Internal.into(),
            });
        }
        if devices > 0 {
            all.total.errors.push(SyncDeviceError {
                device: "peer".to_owned(),
                error: AppCode::Internal.into(),
            });
        }
        let out = sync_summary(&all);
        assert_eq!((out.pulled, out.pushed, out.failed), (4, 3, 0));
        let wire = serde_json::to_value(out).expect("sync");
        assert_eq!(
            wire["transport_errors"].as_u64().unwrap_or(0),
            methods as u64
        );
        assert_eq!(wire["device_errors"].as_u64().unwrap_or(0), devices);
    }
}
