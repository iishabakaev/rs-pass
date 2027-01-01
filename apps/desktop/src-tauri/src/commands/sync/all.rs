//! Every vault of the account at once: header "Sync now", background rounds, rekey.

use rs_pass_diagnostics::Step;
use rs_pass_model::VaultId;
use rs_pass_vault::{Vault, each_vault};
use serde::Serialize;
use specta::Type;
use tauri::AppHandle;

use super::{SyncResult, sync_once};
use crate::commands::blocking;
use crate::error::{CommandError, CommandResult, ErrorCode, command};
use crate::state::Session;

/// One vault's outcome in a run over several vaults.
pub type VaultOutcome = (VaultId, CommandResult<Option<SyncResult>>);

/// A vault whose run (sync, or attach) failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Type)]
pub struct SyncVaultError {
    pub vault: String,
    pub error: CommandError,
}

impl SyncVaultError {
    pub(crate) fn new(vault: VaultId, error: CommandError) -> Self {
        Self {
            vault: vault.to_string(),
            error,
        }
    }
}

/// Header "Sync now": every vault of the account in one go.
#[derive(Debug, Clone, Default, Serialize, Type)]
pub struct SyncAllResult {
    /// Vaults that sync (folder, server or direct); 0 = nothing to sync.
    pub attached: u32,
    /// Sum over the vaults that synced.
    pub total: SyncResult,
    /// One per vault whose run failed.
    pub errors: Vec<SyncVaultError>,
}

impl SyncAllResult {
    pub(crate) fn collect(results: &[VaultOutcome]) -> Self {
        let mut all = Self::default();
        for (vault, result) in results {
            match result {
                Ok(Some(r)) => {
                    all.attached += 1;
                    all.total = std::mem::take(&mut all.total).plus(r.clone());
                }
                Ok(None) => {}
                Err(e) if e.code == ErrorCode::Locked => {}
                Err(e) => {
                    all.attached += 1;
                    all.errors.push(SyncVaultError::new(*vault, e.clone()));
                }
            }
        }
        all
    }
}

/// Every attached vault now, off the main thread; reported like a background round.
#[tauri::command]
#[specta::specta]
pub async fn sync_now_all(app: AppHandle) -> CommandResult<SyncAllResult> {
    command(Step::Sync, async {
        let handle = app.clone();
        blocking(app, move |_| crate::sync::run_now(&handle)).await
    })
    .await
}

/// Some vault of the account syncs (enables the header "Sync now").
#[tauri::command]
#[specta::specta]
pub async fn sync_any_attached(app: AppHandle) -> CommandResult<bool> {
    command(Step::Sync, async { blocking(app, any_attached).await }).await
}

pub(crate) fn any_attached(s: &Session) -> CommandResult<bool> {
    s.with_account(|a| {
        for v in a.vaults() {
            if attached(v)? {
                return Ok(true);
            }
        }
        Ok(false)
    })
}

/// `v` syncs through a folder, a server or directly.
pub(crate) fn attached(v: &Vault) -> CommandResult<bool> {
    if v.sync_p2p()?.is_some() {
        return Ok(true);
    }
    Ok(v.sync_folder()?.is_some() || v.sync_server()?.is_some())
}

/// Every vault of the account, [`rs_pass_vault::VAULTS_AT_ONCE`] at a time (background worker,
/// "Sync now"). A failing or slow vault does not stop or delay the others.
/// [`ErrorCode::Locked`] while locked.
pub(crate) fn sync_all(s: &Session) -> CommandResult<Vec<VaultOutcome>> {
    let ids = s.with_account(|a| Ok(a.vaults().iter().map(Vault::id).collect::<Vec<_>>()))?;
    Ok(each_vault(ids, |id| (id, sync_once(s, id))))
}

#[cfg(test)]
mod tests {
    use std::io::copy;
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use secrecy::SecretString;

    use super::{SyncAllResult, SyncVaultError, any_attached, sync_all};
    use crate::commands::sync::{SyncResult, sync_once};
    use crate::commands::tests::{PASSWORD, personal, server, session};
    use crate::commands::{vault, vaults};
    use crate::error::{CommandError, CommandResult};
    use crate::sync::guard;

    /// TCP proxy to `target` that, once `stalled`, accepts and never answers.
    struct StallProxy {
        url: String,
        stalled: Arc<AtomicBool>,
        held: Arc<Mutex<Vec<TcpStream>>>,
        waiting: std::sync::mpsc::Receiver<()>,
    }

    impl StallProxy {
        fn new(target: &str) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let url = format!("http://{}", listener.local_addr().expect("addr"));
            let target = target.trim_start_matches("http://").to_owned();
            let stalled = Arc::new(AtomicBool::new(false));
            let held = Arc::new(Mutex::new(Vec::new()));
            let (arrived, waiting) = std::sync::mpsc::channel();
            let (flag, open) = (Arc::clone(&stalled), Arc::clone(&held));
            std::thread::spawn(move || {
                for client in listener.incoming().map_while(Result::ok) {
                    if flag.load(Ordering::SeqCst) {
                        guard(&open).push(client);
                        let _ = arrived.send(());
                    } else if let Ok(upstream) = TcpStream::connect(&target) {
                        forward(client, upstream);
                    }
                }
            });
            Self {
                url,
                stalled,
                held,
                waiting,
            }
        }

        /// Closes the stalled connections (the client fails at once) and forwards again.
        fn release(&self) {
            self.stalled.store(false, Ordering::SeqCst);
            guard(&self.held).clear();
        }
    }

    fn forward(client: TcpStream, upstream: TcpStream) {
        for (mut from, mut to) in [
            (client.try_clone(), upstream.try_clone()),
            (Ok(upstream), Ok(client)),
        ]
        .into_iter()
        .filter_map(|(a, b)| Some((a.ok()?, b.ok()?)))
        {
            std::thread::spawn(move || {
                let _ = copy(&mut from, &mut to);
                let _ = to.shutdown(std::net::Shutdown::Write);
            });
        }
    }

    #[test]
    fn a_network_failure_after_lock_does_not_restore_the_cleared_sync_error() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let srv = server(&dir);
        let proxy = StallProxy::new(&srv.url);
        let s = session(&dir);
        vault::create(&s, &SecretString::from(PASSWORD))?;
        let id = personal(&s);
        s.with_vault_id(id, |v| Ok(v.sync_attach_server(&proxy.url, None)?))?;
        sync_once(&s, id)?;
        proxy.stalled.store(true, Ordering::SeqCst);

        let result = std::thread::scope(|scope| {
            let running = scope.spawn(|| sync_all(&s));
            let arrived = proxy.waiting.recv_timeout(Duration::from_secs(5));
            s.lock();
            proxy.release();
            arrived.expect("stalled connection");
            running.join().expect("sync thread")
        })?;
        let batch = SyncAllResult::collect(&result);
        assert_eq!(batch.errors, []);
        assert!(s.sync.last(id).error.is_none());
        assert!(s.sync.last(id).at.is_none());
        Ok(())
    }

    #[test]
    fn a_stalled_server_does_not_delay_a_folder_vault() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let srv = server(&dir);
        let proxy = StallProxy::new(&srv.url);
        let s = session(&dir);
        vault::create(&s, &SecretString::from(PASSWORD))?;
        let stuck = personal(&s);
        s.with_vault_id(stuck, |v| Ok(v.sync_attach_server(&proxy.url, None)?))?;
        sync_once(&s, stuck)?;
        let work = crate::item_view::parse_vault_id(&vaults::add(&s, "Work")?.id)?;
        let folder = dir.path().join("shared");
        std::fs::create_dir_all(&folder).expect("folder");
        s.with_vault_id(work, |v| Ok(v.sync_attach(&folder)?))?;

        proxy.stalled.store(true, Ordering::SeqCst);
        let before = s.sync.last(work).at;
        let results = std::thread::scope(|scope| {
            let running = scope.spawn(|| sync_all(&s));
            let started = Instant::now();
            while s.sync.last(work).at == before && started.elapsed() < Duration::from_secs(10) {
                std::thread::sleep(Duration::from_millis(20));
            }
            let synced = s.sync.last(work).at != before;
            let waiting = !running.is_finished();
            proxy.release();
            assert!(synced, "the folder vault synced while the server stalled");
            assert!(waiting, "the server vault was still waiting");
            running.join().expect("sync thread")
        })?;
        let order: Vec<_> = results.iter().map(|(id, _)| *id).collect();
        assert_eq!(order, [stuck, work]);
        assert!(matches!(results[1].1, Ok(Some(_))));
        Ok(())
    }

    #[test]
    fn sync_all_counts_attached_vaults_and_names_failed_ones() -> CommandResult<()> {
        let one = SyncResult {
            pulled: 2,
            pushed: 1,
            ..SyncResult::default()
        };
        let [one_id, none_id, two_id, failed] =
            [1, 2, 3, 4].map(|n| rs_pass_model::VaultId::from_bytes([n; 16]));
        let error =
            CommandError::from(rs_pass_vault::Error::Rekeyed).at(rs_pass_diagnostics::Step::Sync);
        let all = SyncAllResult::collect(&[
            (one_id, Ok(Some(one.clone()))),
            (none_id, Ok(None)),
            (two_id, Ok(Some(one))),
            (failed, Err(error.clone())),
        ]);
        assert_eq!(
            (all.attached, all.total.pulled, all.total.pushed),
            (3, 4, 2)
        );
        assert_eq!(all.errors, vec![SyncVaultError::new(failed, error)]);

        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        vault::create(&s, &SecretString::from(PASSWORD))?;
        assert!(!any_attached(&s)?, "a new vault syncs nowhere");
        assert_eq!(SyncAllResult::collect(&sync_all(&s)?).attached, 0);
        Ok(())
    }
}
