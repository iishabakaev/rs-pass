//! Background sync: on unlock, on folder change events (debounced), and on a timer while
//! unlocked. Emits [`SyncUpdated`] after every round that ran (for "last sync") and when the
//! browser extension changed items or unlock purged expired trash.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

use rs_pass_diagnostics::Step;
use rs_pass_model::{Timestamp, VaultId};
use rs_pass_sync_client::{FolderTransport, FolderWatch};
use serde::Serialize;
use specta::Type;
use tauri::{AppHandle, Manager};
use tauri_specta::Event;

use crate::commands::sync::all::{SyncAllResult, VaultOutcome, sync_all};
use crate::commands::sync::{SyncConflictView, SyncDeviceError, SyncResult};
use crate::error::{CommandError, CommandResult, ErrorCode};
use crate::state::Session;

const INTERVAL: Duration = Duration::from_secs(60);
/// Folder events arrive in bursts while a sync tool writes a log.
const DEBOUNCE: Duration = Duration::from_millis(750);

/// Emitted after a background sync round, after the browser extension saved items and after
/// unlock purged expired trash.
#[derive(Debug, Clone, Serialize, Type, Event)]
#[tauri_specta(event_name = "sync://updated")]
pub struct SyncUpdated {
    pub error: Option<CommandError>,
    /// A refused device log; the rest of that vault's round may have succeeded.
    pub warning: Option<CommandError>,
    /// Items changed (pulled, merged, purged, conflicts, extension saves): views refetch. Otherwise
    /// only sync status ("last sync") changed.
    pub changed: bool,
}

impl SyncUpdated {
    fn collect(results: &[VaultOutcome]) -> Option<Self> {
        let mut changed = false;
        let mut ran = false;
        let mut error: Option<CommandError> = None;
        let mut warning = None;
        for (_, result) in results {
            match result {
                Ok(Some(r)) => {
                    ran = true;
                    changed |=
                        r.pulled > 0 || r.merged > 0 || r.purged > 0 || !r.conflicts.is_empty();
                    if warning.is_none() {
                        warning = r
                            .transport_errors
                            .first()
                            .map(|e| e.error.clone())
                            .or_else(|| r.errors.first().map(|e| e.error.clone()));
                    }
                }
                Ok(None) => {}
                Err(e) if e.code == ErrorCode::Locked => {}
                Err(e) => {
                    changed = true;
                    // `rekeyed` needs the user (banner); other errors only inform.
                    if error.as_ref().is_none_or(|e| e.code != ErrorCode::Rekeyed) {
                        error = Some(e.clone());
                    }
                }
            }
        }
        (changed || ran).then_some(Self {
            error,
            warning,
            changed,
        })
    }
}

/// Outcome of a vault's last run, kept for the status panel; cleared on lock.
#[derive(Debug, Clone, Default)]
pub struct LastSync {
    pub at: Option<Timestamp>,
    pub error: Option<CommandError>,
    pub device_errors: Vec<SyncDeviceError>,
    pub transport_errors: Vec<crate::commands::sync::SyncTransportError>,
    /// Conflicts seen since unlock, newest last.
    pub conflicts: Vec<SyncConflictView>,
}

#[derive(Debug, Default)]
pub struct SyncRuntime {
    trigger: Mutex<Option<Sender<()>>>,
    watches: Mutex<BTreeMap<VaultId, FolderWatch>>,
    last: Mutex<BTreeMap<VaultId, LastSync>>,
    /// Held for a vault's whole round: background, "Sync now" and pairing never run two
    /// rounds of one vault at once (rounds of different vaults do run at once).
    rounds: Mutex<BTreeMap<VaultId, Arc<Mutex<()>>>>,
    /// Folder picked on the join screen, kept until `sync_join` runs.
    pub join_folder: Mutex<Option<PathBuf>>,
}

pub(crate) fn guard<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl SyncRuntime {
    pub fn last(&self, vault: VaultId) -> LastSync {
        guard(&self.last).get(&vault).cloned().unwrap_or_default()
    }

    /// Lock `vault`'s round with it; a second round of the vault waits for the first.
    pub fn round(&self, vault: VaultId) -> Arc<Mutex<()>> {
        Arc::clone(guard(&self.rounds).entry(vault).or_default())
    }

    /// A round that ended because the session locked meanwhile leaves nothing behind.
    pub fn record(
        &self,
        vault: VaultId,
        at: Timestamp,
        result: &CommandResult<Option<SyncResult>>,
    ) {
        if result.as_ref().is_err_and(|e| e.code == ErrorCode::Locked) {
            return;
        }
        let mut all = guard(&self.last);
        let last = all.entry(vault).or_default();
        match result {
            Ok(Some(r)) => {
                last.at = Some(at);
                last.error = None;
                last.device_errors.clone_from(&r.errors);
                last.transport_errors.clone_from(&r.transport_errors);
                last.conflicts.extend(r.conflicts.iter().cloned());
            }
            Ok(None) => {}
            Err(e) => last.error = Some(e.clone()),
        }
    }

    /// Asks the worker for a sync soon.
    pub fn request(&self) {
        if let Some(tx) = guard(&self.trigger).as_ref() {
            let _ = tx.send(());
        }
    }

    /// Watches `transport`'s device logs for `vault`; replaces a previous watch.
    pub fn watch(&self, vault: VaultId, transport: &FolderTransport) {
        let tx = guard(&self.trigger).clone();
        let watch = FolderWatch::start(transport, move |_| {
            if let Some(tx) = &tx {
                let _ = tx.send(());
            }
        });
        match watch {
            Ok(w) => guard(&self.watches).insert(vault, w),
            Err(_) => guard(&self.watches).remove(&vault),
        };
    }

    /// After detaching `vault`: stop its watch, forget its results.
    pub fn forget(&self, vault: VaultId) {
        guard(&self.watches).remove(&vault);
        guard(&self.last).remove(&vault);
    }

    /// On lock: stop watching, forget results.
    pub fn reset(&self) {
        guard(&self.watches).clear();
        guard(&self.last).clear();
        guard(&self.rounds).clear();
    }
}

pub fn spawn_worker(app: AppHandle) {
    let (tx, rx) = mpsc::channel();
    *guard(&app.state::<Session>().sync.trigger) = Some(tx);
    thread::spawn(move || {
        loop {
            match rx.recv_timeout(INTERVAL) {
                Ok(()) => {
                    thread::sleep(DEBOUNCE);
                    while rx.try_recv().is_ok() {}
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
            run_in_background(&app);
        }
    });
}

fn run_in_background(app: &AppHandle) {
    let session = app.state::<Session>();
    match sync_all(&session) {
        Ok(results) => report(app, &results),
        Err(e) if e.code == ErrorCode::Locked => {}
        Err(e) => {
            let _ = SyncUpdated {
                error: Some(e.at(Step::Sync)),
                warning: None,
                changed: false,
            }
            .emit(app);
        }
    }
}

/// Header "Sync now" and the browser extension: every vault now, reported like a background
/// round.
pub fn run_now(app: &AppHandle) -> CommandResult<SyncAllResult> {
    let session = app.state::<Session>();
    let results = sync_all(&session)?;
    report(app, &results);
    Ok(SyncAllResult::collect(&results))
}

/// Views refetch, the SSH agent reloads keys, `rekeyed` raises the banner.
fn report(app: &AppHandle, results: &[VaultOutcome]) {
    let Some(event) = SyncUpdated::collect(results) else {
        return;
    };
    if event.changed {
        crate::commands::items::refresh_providers(app);
    }
    let _ = event.emit(app);
}

/// After unlock, create, join or attach: purge expired trash of vaults that sync nowhere
/// (the others purge after a round that reached the other side), watch every attached folder, then sync once. A server
/// has no change feed: it syncs on the timer and on request.
pub fn after_unlock(app: &AppHandle) {
    restore_services(app, Start::Unlock);
}

/// Rekey already ran a full explicit sync including Direct. Restore watchers and
/// endpoints without queuing a duplicate round or announcing a stale unlock.
pub(crate) fn after_rekey(app: &AppHandle, generation: u64) {
    restore_services(app, Start::Rekey(generation));
}

#[derive(Clone, Copy)]
enum Start {
    Unlock,
    Rekey(u64),
}

impl Start {
    fn announce(self, session: &Session, broadcast: impl FnOnce()) -> bool {
        if let Self::Rekey(generation) = self {
            return session
                .with_account(|_| {
                    if session.generation() != generation {
                        return Ok(false);
                    }
                    broadcast();
                    Ok(true)
                })
                .unwrap_or(false);
        }
        broadcast();
        true
    }

    fn request(self, sync: &SyncRuntime) {
        if matches!(self, Self::Unlock) {
            sync.request();
        }
    }
}

fn restore_services(app: &AppHandle, start: Start) {
    let session = app.state::<Session>();
    if !start.announce(&session, || {
        crate::bridge::broadcast(app, rs_pass_bridge::EventKind::Unlocked);
    }) {
        return;
    }
    crate::ssh_agent::refresh_keys(app);
    if purge_unsynced(&session) > 0 {
        let _ = SyncUpdated {
            error: None,
            warning: None,
            changed: true,
        }
        .emit(app);
    }
    #[cfg(mobile)]
    crate::mobile::locked::refresh_later(app);
    let attached = session.with_account(|a| {
        let mut folders = Vec::new();
        let mut p2p: Vec<rs_pass_model::VaultId> = Vec::new();
        let mut any = false;
        for v in a.vaults() {
            if v.sync_p2p()?.is_some() {
                p2p.push(v.id());
                any = true;
            }
            if let Some(folder) = v.sync_folder()? {
                any = true;
                #[cfg(target_os = "android")]
                if rs_pass_sync_client::document_tree::is_document_tree(&folder) {
                    continue;
                }
                folders.extend(
                    FolderTransport::open(&folder, v.id())
                        .ok()
                        .map(|t| (v.id(), t)),
                );
            }
            any |= v.sync_server()?.is_some();
        }
        Ok((folders, p2p, any))
    });
    let Ok((folders, p2p, any)) = attached else {
        return;
    };
    if !p2p.is_empty() {
        serve_p2p(app, p2p, start);
    }
    for (vault, transport) in &folders {
        session.sync.watch(*vault, transport);
    }
    if any {
        start.request(&session.sync);
    }
}

/// Auto-purge of the vaults with no transport; returns the count. A vault that fails keeps
/// its items until the next unlock.
pub(crate) fn purge_unsynced(session: &Session) -> usize {
    session
        .with_account(|a| {
            Ok(a.vaults_mut()
                .iter_mut()
                .filter(|v| v.syncs().is_ok_and(|syncs| !syncs))
                .map(|v| v.purge_expired(crate::item_view::now()).unwrap_or(0))
                .sum())
        })
        .unwrap_or(0)
}

/// Endpoints own a tokio runtime: started on a plain thread, never on Tauri's. Peers can pull
/// from them while the vault stays unlocked.
fn serve_p2p(app: &AppHandle, vaults: Vec<rs_pass_model::VaultId>, start: Start) {
    let app = app.clone();
    std::thread::spawn(move || {
        let session = app.state::<Session>();
        for vault in vaults {
            if let Err(e) = session.p2p.served(&session, vault)
                && e.code != ErrorCode::Locked
            {
                let _ = e.at(Step::Sync);
            }
        }
        start.request(&session.sync);
    });
}

#[cfg(test)]
mod tests {
    use rs_pass_model::{Item, ItemId, ItemKind, Note, SecretText, Timestamp, VaultId};
    use rs_pass_vault::{Scope, SyncReport};
    use secrecy::SecretString;

    use super::{SyncUpdated, purge_unsynced};
    use crate::commands::sync::{SyncResult, all::SyncAllResult, status, sync_once, synced};
    use crate::commands::tests::{PASSWORD, personal, session};
    use crate::commands::{vault, vaults};
    use crate::error::{CommandError, CommandResult, ErrorCode};

    const DAY_MS: i64 = 24 * 60 * 60 * 1000;

    #[test]
    fn rekey_restores_services_only_for_the_reopened_session_without_another_round()
    -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        let pw = SecretString::from(PASSWORD);
        let (tx, rx) = super::mpsc::channel();
        *super::guard(&s.sync.trigger) = Some(tx);
        let mut events = 0;
        let start = super::Start::Rekey(s.generation().wrapping_add(1));
        assert!(!start.announce(&s, || events += 1));
        vault::create(&s, &pw)?;
        assert!(start.announce(&s, || events += 1));
        // Both the immediate request and the Direct endpoint's completion.
        start.request(&s.sync);
        start.request(&s.sync);
        assert!(rx.try_recv().is_err());
        super::Start::Unlock.request(&s.sync);
        super::Start::Unlock.request(&s.sync);
        assert_eq!(rx.try_iter().count(), 2);

        s.lock();
        assert!(!start.announce(&s, || events += 1));
        vault::unlock(&s, &pw, None)?;
        assert!(!start.announce(&s, || events += 1));
        assert_eq!(events, 1);
        Ok(())
    }

    #[test]
    fn refused_device_log_keeps_its_code_in_status_batch_and_event_until_retry() -> CommandResult<()>
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let peer_dir = tempfile::tempdir().expect("peer");
        let s = session(&dir);
        let peer = session(&peer_dir);
        let password = SecretString::from(PASSWORD);
        let kit = vault::create(&s, &password)?.emergency_kit;
        let id = personal(&s);
        let folder = dir.path().join("shared");
        std::fs::create_dir(&folder).expect("folder");
        s.with_vault(|v| Ok(v.sync_attach(&folder)?))?;
        sync_once(&s, id)?;
        *peer.sync.join_folder.lock().expect("lock") = Some(folder.clone());
        crate::commands::sync::join(&peer, &password, &SecretString::from(kit.secret_key))?;
        crate::commands::items::create(&peer, &crate::commands::tests::login(Some("secret")))?;
        sync_once(&peer, id)?;
        let device = peer.with_vault(|v| {
            Ok(v.devices()?
                .into_iter()
                .find(|d| d.current)
                .expect("peer")
                .id)
        })?;
        let path = folder
            .join(id.to_string())
            .join("devices")
            .join(format!("{device}.log"));
        let valid = std::fs::read(&path).expect("log");
        let mut corrupt = valid.clone();
        let at = corrupt.len() - 80;
        *corrupt.get_mut(at).expect("frame") ^= 1;
        std::fs::write(&path, corrupt).expect("corrupt log");

        let result = sync_once(&s, id)?.expect("attached");
        let error = &result.errors[0].error;
        assert_eq!(
            error.diagnostic.as_deref(),
            Some("DESK-SYNC-PROTO-SIGNATURE")
        );
        assert_eq!(result.errors[0].device, device.to_string());
        let stored = status(&s, id)?;
        assert_eq!(&stored.device_errors[0].error, error);
        assert!(
            stored.last_error.is_none(),
            "the rest of the round succeeded"
        );
        let outcomes = [(id, Ok(Some(result.clone())))];
        let batch = SyncAllResult::collect(&outcomes);
        assert_eq!(&batch.total.errors[0].error, error);
        let event = SyncUpdated::collect(&outcomes).expect("event");
        assert!(event.error.is_none());
        assert_eq!(event.warning.as_ref(), Some(error));

        std::fs::write(&path, valid).expect("restore log");
        assert!(sync_once(&s, id)?.expect("attached").pulled > 0);
        assert!(status(&s, id)?.device_errors.is_empty());
        s.lock();
        assert!(s.sync.last(id).device_errors.is_empty());
        Ok(())
    }

    #[test]
    fn failed_round_keeps_its_code_in_status_batch_and_event_until_retry() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        vault::create(&s, &SecretString::from(PASSWORD))?;
        let id = personal(&s);
        let folder = dir.path().join("shared");
        std::fs::create_dir(&folder).expect("folder");
        s.with_vault_id(id, |v| Ok(v.sync_attach(&folder)?))?;
        sync_once(&s, id)?;
        let join = folder.join(id.to_string()).join("vault.join");
        let valid = std::fs::read(&join).expect("join");
        std::fs::write(&join, b"\xff").expect("corrupt join");

        let result = sync_once(&s, id);
        let error = result.as_ref().unwrap_err();
        assert_eq!(error.diagnostic.as_deref(), Some("DESK-SYNC-PROTO-FORMAT"));
        assert_eq!(status(&s, id)?.last_error.as_ref(), Some(error));
        let outcomes = [(id, result.clone())];
        let batch = SyncAllResult::collect(&outcomes);
        assert_eq!(&batch.errors[0].error, error);
        let event = SyncUpdated::collect(&outcomes).expect("failed round event");
        assert_eq!(event.error.as_ref(), Some(error));
        let json = serde_json::to_value(&event).expect("event JSON");
        assert_eq!(json["error"]["diagnostic"], "DESK-SYNC-PROTO-FORMAT");
        assert!(json["error"].get("cause").is_none());

        std::fs::write(&join, valid).expect("restore join");
        sync_once(&s, id)?;
        assert!(status(&s, id)?.last_error.is_none());
        assert!(s.sync.last(id).at.is_some());
        std::fs::write(&join, b"\xff").expect("corrupt join again");
        assert!(sync_once(&s, id).is_err());
        s.lock();
        assert!(s.sync.last(id).error.is_none());
        Ok(())
    }

    #[test]
    fn background_event_preserves_rekey_code_and_ignores_interrupted_rounds() {
        let [first, second] = [1, 2].map(|n| VaultId::from_bytes([n; 16]));
        let rekeyed =
            CommandError::from(rs_pass_vault::Error::Rekeyed).at(rs_pass_diagnostics::Step::Sync);
        let failed =
            CommandError::from(rs_pass_vault::Error::Revoked).at(rs_pass_diagnostics::Step::Sync);
        for errors in [[rekeyed.clone(), failed.clone()], [failed, rekeyed.clone()]] {
            let outcomes = [
                (first, Err(errors[0].clone())),
                (second, Err(errors[1].clone())),
            ];
            let event = SyncUpdated::collect(&outcomes).expect("event");
            assert_eq!(event.error, Some(rekeyed.clone()));
            assert!(event.changed);
        }
        let interrupted = [(first, Err(ErrorCode::Locked.into())), (second, Ok(None))];
        assert!(SyncUpdated::collect(&interrupted).is_none());
        let batch = SyncAllResult::collect(&interrupted);
        assert_eq!(batch.errors, []);
        assert_eq!(batch.attached, 0);
        let completed = [(first, Ok(Some(SyncResult::default())))];
        let event = SyncUpdated::collect(&completed).expect("completed event");
        assert!(event.error.is_none());
        assert!(!event.changed);
    }

    fn trashed_31_days_ago(vault: VaultId) -> Item {
        let now = crate::item_view::now().0;
        Item {
            id: ItemId::new_random(),
            vault_id: vault,
            title: "old".into(),
            tags: Vec::new(),
            favorite: false,
            notes: None,
            custom: Vec::new(),
            created: Timestamp(now - 40 * DAY_MS),
            modified: Timestamp(now - 40 * DAY_MS),
            deleted_at: Some(Timestamp(now - 31 * DAY_MS)),
            attachments: rs_pass_model::Attachments::default(),
            kind: ItemKind::Note(Note {
                body: SecretText::from("old".to_owned()),
            }),
        }
    }

    #[test]
    fn expired_trash_goes_on_unlock_without_transport_and_after_a_round_with_one()
    -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        vault::create(&s, &SecretString::from(PASSWORD))?;
        let local = personal(&s);
        let shared = crate::item_view::parse_vault_id(&vaults::add(&s, "Work")?.id)?;
        let folder = dir.path().join("shared");
        std::fs::create_dir_all(&folder).expect("folder");
        s.with_vault_id(shared, |v| Ok(v.sync_attach(&folder)?))?;
        for id in [local, shared] {
            s.with_vault_id(id, |v| Ok(v.import(vec![trashed_31_days_ago(id)])?))?;
        }
        let trashed = |id| s.with_vault_id(id, |v| Ok(v.list(Scope::Trash)?.len()));

        assert_eq!(purge_unsynced(&s), 1, "only the vault that syncs nowhere");
        assert_eq!((trashed(local)?, trashed(shared)?), (0, 1));
        let round = sync_once(&s, shared)?.expect("attached");
        assert_eq!(round.purged, 1);
        assert_eq!(trashed(shared)?, 0);
        Ok(())
    }

    #[test]
    fn only_a_round_that_reached_the_other_side_purges() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        vault::create(&s, &SecretString::from(PASSWORD))?;
        let id = personal(&s);
        s.with_vault_id(id, |v| Ok(v.import(vec![trashed_31_days_ago(id)])?))?;
        let round = |exchanged| {
            let report = SyncReport {
                exchanged,
                ..SyncReport::default()
            };
            s.with_vault_id(id, |v| Ok(synced(v, &report)?.purged))
        };
        assert_eq!(round(false)?, 0, "no peer reached");
        assert_eq!(s.with_vault_id(id, |v| Ok(v.list(Scope::Trash)?.len()))?, 1);
        assert_eq!(round(true)?, 1);
        Ok(())
    }
}
