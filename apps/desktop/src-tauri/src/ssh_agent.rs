//! Desktop SSH agent (`docs/product/ssh.md` § Desktop app): serves vault `ssh_key` items
//! while the device setting is on; approval by native dialog, locked signing waits for unlock.

mod approval;
mod endpoint;
mod keys;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rs_pass_ssh_agent::{HostLookup, KnownHostsLookup, SshAgent};
use ssh_key::public::KeyData;
use tauri::async_runtime::JoinHandle;
use tauri::{AppHandle, Manager};
use tauri_specta::Event as _;

use crate::commands::ssh_agent::{SshAgentKey, SshAgentStatus, SshAgentUnlock};
use crate::state::Session;
use approval::DialogApprover;
use endpoint::Endpoint;
use keys::{AgentHost, DesktopKeys, KeyCache};

/// How long a signature waits for the user to unlock the app.
const UNLOCK_WAIT: Duration = Duration::from_mins(1);

/// Managed state: the listener task while the agent is on, and the locked-state key cache.
#[derive(Debug)]
pub struct AgentRuntime {
    endpoint: Endpoint,
    cache: KeyCache,
    server: Mutex<Option<Listener>>,
    policy: Mutex<SignaturePolicy>,
}

#[derive(Debug)]
struct Listener {
    task: JoinHandle<()>,
    active: Arc<AtomicBool>,
}

#[derive(Debug)]
struct SignaturePolicy {
    required: bool,
    version: u64,
}

impl AgentRuntime {
    fn new(data: &Path, required: bool) -> Self {
        Self {
            endpoint: Endpoint::new(data),
            cache: KeyCache::load(data.join("ssh-keys.json")),
            server: Mutex::new(None),
            policy: Mutex::new(SignaturePolicy {
                required,
                version: 0,
            }),
        }
    }

    fn server(&self) -> MutexGuard<'_, Option<Listener>> {
        self.server.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn is_running(&self) -> bool {
        self.server().is_some()
    }
}

impl AgentHost for AppHandle {
    fn session(&self) -> &Session {
        self.state::<Session>().inner()
    }

    fn cache(&self) -> &KeyCache {
        &self.state::<AgentRuntime>().inner().cache
    }

    /// Brings up the main window (it shows the unlock screen) and tells the UI why.
    fn unlock_requested(&self, key_title: &str, waiting: bool) {
        if waiting && let Some(window) = self.get_webview_window("main") {
            let _ = window.show();
            #[cfg(desktop)]
            let _ = window.unminimize();
            let _ = window.set_focus();
        }
        let event = SshAgentUnlock {
            key_title: key_title.to_owned(),
            waiting,
        };
        let _ = event.emit(self);
    }

    fn lock(&self) {
        crate::autolock::lock(self);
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

/// Registers the state; starts the agent if the setting is on.
pub fn setup(app: &AppHandle, data: &Path) {
    app.manage(AgentRuntime::new(
        data,
        app.state::<Session>()
            .prefs
            .get()
            .ssh_signature_verification,
    ));
    if app.state::<Session>().prefs.get().ssh_agent_enabled && start(app).is_err() {
        log_failure("START");
    }
}

fn log_failure(stage: &'static str) {
    use rs_pass_diagnostics::{Cause, Step};

    let _ = crate::error::CommandError::with_cause(
        crate::error::ErrorCode::SshAgentUnavailable,
        Cause::named("AGENT", stage),
    )
    .at(Step::SshAgent);
}

/// # Errors
/// Socket directory, stale socket or bind errors.
pub fn start(app: &AppHandle) -> std::io::Result<()> {
    let runtime = app.state::<AgentRuntime>();
    let mut server = runtime.server();
    if server.is_none() {
        let known_hosts =
            directories::BaseDirs::new().map(|d| d.home_dir().join(".ssh").join("known_hosts"));
        let active = Arc::new(AtomicBool::new(true));
        let agent = SshAgent::new(
            DesktopKeys::new(app.clone(), UNLOCK_WAIT),
            DialogApprover::new(app.clone(), Arc::clone(&active)),
            KnownHostsFile(known_hosts),
        );
        *server = Some(Listener {
            task: runtime.endpoint.serve(agent)?,
            active,
        });
    }
    drop(server);
    refresh_keys(app);
    Ok(())
}

/// Stops listening, removes the socket and the key cache.
pub fn stop(app: &AppHandle) {
    let runtime = app.state::<AgentRuntime>();
    if let Some(listener) = runtime.server().take() {
        listener.active.store(false, Ordering::Release);
        listener.task.abort();
        runtime.endpoint.cleanup();
    }
    runtime.cache.clear();
}

/// Updates the locked-state key cache from the unlocked vault. Called before lock; call
/// after unlock and item changes too.
pub fn refresh_keys(app: &AppHandle) {
    let Some(runtime) = app.try_state::<AgentRuntime>() else {
        return;
    };
    let session = app.state::<Session>();
    if runtime.is_running() && session.is_unlocked() {
        keys::current(&session, &runtime.cache, true);
    }
}

pub fn status(app: &AppHandle) -> SshAgentStatus {
    let runtime = app.state::<AgentRuntime>();
    let running = runtime.is_running();
    let keys = keys::current(&app.state::<Session>(), &runtime.cache, running);
    let required = runtime
        .policy
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .required;
    SshAgentStatus {
        enabled: running,
        verification_required: required,
        verification_available: rs_pass_user_presence::available(),
        socket: runtime.endpoint.display(),
        env_line: runtime.endpoint.env_line(),
        keys: keys
            .iter()
            .map(|k| SshAgentKey {
                title: k.title.clone(),
                fingerprint: k.fingerprint(),
                hosts: k.hosts.clone(),
            })
            .collect(),
    }
}

pub(crate) fn set_verification(
    app: &AppHandle,
    s: &Session,
    required: bool,
    password: &secrecy::SecretString,
) -> crate::error::CommandResult<()> {
    let generation = s.generation();
    s.verify_password(password)?;
    if required && !rs_pass_user_presence::available() {
        return Err(crate::error::ErrorCode::BiometricUnavailable.into());
    }
    s.with_account(|_| {
        if s.generation() != generation {
            return Err(crate::error::ErrorCode::Locked.into());
        }
        let runtime = app.state::<AgentRuntime>();
        let mut policy = runtime
            .policy
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        s.prefs
            .update(|p| p.ssh_signature_verification = required)?;
        policy.required = required;
        policy.version = policy.version.wrapping_add(1);
        Ok(())
    })
}
