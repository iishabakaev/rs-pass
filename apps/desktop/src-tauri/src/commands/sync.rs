//! Sync through a shared folder or a sync server (`docs/product/sync.md`). Folders are picked
//! in native dialogs from Rust.

pub mod all;
pub mod attach;
pub mod devices;
pub mod managed;
pub mod p2p;
mod rounds;
pub mod usage;

use std::collections::BTreeMap;

use rs_pass_crypto::SecretKey;
use rs_pass_diagnostics::Step;
use rs_pass_model::{DeviceId, Hlc, ItemId, VaultId};
use rs_pass_vault::{Scope, SyncMethod, SyncReport, Vault};
use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;
use specta::Type;
use tauri::{AppHandle, Manager};
#[cfg(desktop)]
use tauri_plugin_dialog::{DialogExt, FilePath};

use super::blocking;
use super::sharing::VaultsJoined;
use crate::error::{CommandError, CommandResult, ErrorCode, at, command, internal};
use crate::item_view::{self, ItemSummary, iso, now, parse_vault_id};
use crate::state::Session;

#[derive(Debug, Clone, Serialize, Type)]
pub struct SyncConflictView {
    /// `null` if the item is gone (purged) by now.
    pub item: Option<ItemSummary>,
    /// Secret field: the losing value is in the item's history.
    pub secret: bool,
    /// History version holding the displaced value (`item_history` id).
    pub displaced_version: String,
    pub displaced_device: String,
}

#[derive(Debug, Clone, Serialize, Type)]
pub struct SyncDeviceError {
    pub device: String,
    pub error: CommandError,
}

#[derive(Debug, Clone, Serialize, Type)]
pub struct SyncTransportError {
    pub transport: String,
    pub error: CommandError,
}

#[derive(Debug, Clone, Default, Serialize, Type)]
pub struct SyncResult {
    pub pushed: u32,
    pub pulled: u32,
    pub merged: u32,
    /// Items purged after 30 days in trash, once this round had merged.
    pub purged: u32,
    pub conflicts: Vec<SyncConflictView>,
    /// Other devices' logs that could not be read; their changes wait for the next run.
    pub errors: Vec<SyncDeviceError>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transport_errors: Vec<SyncTransportError>,
}

impl SyncResult {
    pub(crate) fn plus(mut self, other: Self) -> Self {
        self.pushed = self.pushed.saturating_add(other.pushed);
        self.pulled = self.pulled.saturating_add(other.pulled);
        self.merged = self.merged.saturating_add(other.merged);
        self.purged = self.purged.saturating_add(other.purged);
        self.conflicts.extend(other.conflicts);
        self.errors.extend(other.errors);
        self.transport_errors.extend(other.transport_errors);
        self
    }
}

#[derive(Debug, Serialize, Type)]
pub struct SyncStatus {
    /// Path of the attached sync folder, if configured.
    pub folder: Option<String>,
    /// Display only. The server origin may end in `/…` to hide its deployment path.
    pub server: Option<String>,
    /// Other devices join a server-synced vault with this id.
    pub vault_id: String,
    /// Direct (P2P) sync settings; `null` unless the vault syncs P2P.
    pub p2p: Option<P2pStatus>,
    pub last_sync: Option<String>,
    pub last_error: Option<CommandError>,
    pub device_errors: Vec<SyncDeviceError>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transport_errors: Vec<SyncTransportError>,
    pub conflicts: Vec<SyncConflictView>,
}

#[derive(Debug, Serialize, Type)]
pub struct P2pStatus {
    /// Eligible for an offer to this account’s own devices.
    pub can_pair_device: bool,
    /// `null`: no relay; `"n0"`: public n0 relays; else a self-hosted relay URL.
    pub relay: Option<String>,
    /// Look for this vault's devices on the local network.
    pub mdns: bool,
    /// This device's endpoint id (hex), as other devices list it.
    pub id: String,
}

#[tauri::command]
#[specta::specta]
pub async fn sync_status(app: AppHandle, vault: String) -> CommandResult<SyncStatus> {
    command(Step::Sync, async {
        let vault = parse_vault_id(&vault)?;
        blocking(app, move |s| status(s, vault)).await
    })
    .await
}

/// Disconnects the selected sync method, or all methods when omitted. Remote copies are retained.
#[tauri::command]
#[specta::specta]
pub async fn sync_detach(
    app: AppHandle,
    vault: String,
    transport: Option<String>,
) -> CommandResult<SyncStatus> {
    command(Step::Sync, async {
        let vault = parse_vault_id(&vault)?;
        let method = transport
            .map(|t| t.parse::<SyncMethod>().map_err(|_| ErrorCode::InvalidInput))
            .transpose()?;
        blocking(app, move |s| detach_method(s, vault, method)).await
    })
    .await
}

/// Owners: deletes the vault and its history from the attached server, then detaches. Other
/// members and devices can no longer sync it there; every local copy stays.
#[tauri::command]
#[specta::specta]
pub async fn sync_delete_from_server(
    app: AppHandle,
    vault: String,
    master_password: String,
) -> CommandResult<SyncStatus> {
    command(Step::Sync, async {
        let vault = parse_vault_id(&vault)?;
        let master = secrecy::SecretString::from(master_password);
        blocking(app, move |s| delete_from_server(s, vault, &master)).await
    })
    .await
}

pub(crate) fn delete_from_server(
    s: &Session,
    vault: VaultId,
    master: &secrecy::SecretString,
) -> CommandResult<SyncStatus> {
    s.verify_password(master)?;
    s.with_vault_id(vault, |v| Ok(v.delete_from_server()?))?;
    s.sync.forget(vault);
    if s.with_vault_id(vault, |v| Ok(v.sync_p2p()?.is_none()))? {
        s.p2p.stop(vault);
    }
    status(s, vault)
}

#[tauri::command]
#[specta::specta]
pub async fn sync_now(app: AppHandle, vault: String) -> CommandResult<SyncResult> {
    command(Step::Sync, async {
        let vault = parse_vault_id(&vault)?;
        let handle = app.clone();
        let result = blocking(app, move |s| {
            sync_once(s, vault)?.ok_or_else(|| ErrorCode::NotAttached.into())
        })
        .await;
        let result = at(Step::Sync, result);
        // Same banner as a background sync: this device must join again.
        if result.as_ref().is_err_and(|e| e.code == ErrorCode::Rekeyed) {
            let _ = tauri_specta::Event::emit(
                &crate::sync::SyncUpdated {
                    error: result.as_ref().err().cloned(),
                    warning: None,
                    changed: true,
                },
                &handle,
            );
        }
        result
    })
    .await
}

/// First run: folder picker for "Join existing vault". Returns the folder name, `null` if cancelled.
#[tauri::command]
#[specta::specta]
pub async fn sync_join_pick(app: AppHandle) -> CommandResult<Option<String>> {
    command(Step::Sync, async {
        let generation = app.state::<Session>().generation();
        let Some(folder) = pick_folder(&app).await? else {
            return Ok(None);
        };
        blocking(app, move |s| {
            check_picker_generation(s, generation)?;
            let name = folder_display(&folder);
            *s.sync.join_folder.lock().map_err(|_| ErrorCode::Internal)? = Some(folder);
            Ok(Some(name))
        })
        .await
    })
    .await
}

/// First run on macOS or iOS: "Join existing vault" from rs-pass's iCloud Drive folder, as
/// [`sync_join_pick`] does with a picked one. Returns the folder.
#[tauri::command]
#[specta::specta]
pub async fn sync_join_icloud(app: AppHandle) -> CommandResult<String> {
    command(Step::Sync, async {
        blocking(app, move |s| {
            let folder = icloud_folder()?;
            let name = folder.display().to_string();
            *s.sync.join_folder.lock().map_err(|_| ErrorCode::Internal)? = Some(folder);
            Ok(name)
        })
        .await
    })
    .await
}

/// iCloud Drive sync is offered on this platform (macOS, iOS).
#[tauri::command]
#[specta::specta]
#[must_use]
pub fn sync_icloud_supported() -> bool {
    rs_pass_sync_client::icloud::SUPPORTED
}

/// Whether the platform allows Direct sync discovery over mDNS.
#[tauri::command]
#[specta::specta]
#[must_use]
pub fn p2p_discovery_supported() -> bool {
    rs_pass_sync_p2p::lan_discovery_supported()
}

/// rs-pass's folder in iCloud Drive, created on first use. Blocks (not on the main thread).
pub(crate) fn icloud_folder() -> CommandResult<std::path::PathBuf> {
    let folder = rs_pass_sync_client::icloud::folder().ok_or(ErrorCode::IcloudUnavailable)?;
    std::fs::create_dir_all(&folder).map_err(|_| ErrorCode::IcloudUnavailable)?;
    Ok(folder)
}

/// Creates this device's vault from the picked folder; unlocks it and syncs. A folder with
/// several vaults: also joins the others this account may open (listed in the result).
#[tauri::command]
#[specta::specta]
pub async fn sync_join(
    app: AppHandle,
    password: String,
    secret_key: String,
) -> CommandResult<VaultsJoined> {
    command(Step::Sync, async {
        let password = SecretString::from(password);
        let secret_key = SecretString::from(secret_key);
        let handle = app.clone();
        let joined = blocking(app, move |s| join(s, &password, &secret_key)).await?;
        crate::sync::after_unlock(&handle);
        Ok(joined)
    })
    .await
}

/// Creates this device's vault from a sync server; unlocks it and syncs.
#[tauri::command]
#[specta::specta]
pub async fn sync_join_server(
    app: AppHandle,
    server: String,
    vault_id: String,
    password: String,
    secret_key: String,
) -> CommandResult<()> {
    command(Step::Sync, async {
        let password = SecretString::from(password);
        let secret_key = SecretString::from(secret_key);
        let handle = app.clone();
        blocking(app, move |s| {
            join_server(s, &server, &vault_id, &password, &secret_key)
        })
        .await?;
        crate::sync::after_unlock(&handle);
        Ok(())
    })
    .await
}

/// Native folder picker; feature `e2e`: answered by `RS_PASS_E2E_SYNC_FOLDER`.
#[cfg(desktop)]
pub(super) async fn pick_folder(app: &AppHandle) -> CommandResult<Option<std::path::PathBuf>> {
    #[cfg(feature = "e2e")]
    if let Some(folder) = crate::e2e::sync_folder() {
        return Ok(Some(folder));
    }
    let (send, mut receive) = tauri::async_runtime::channel(1);
    app.dialog().file().pick_folder(move |folder| {
        let _ = send.try_send(folder);
    });
    receive
        .recv()
        .await
        .ok_or(ErrorCode::Internal)?
        .map(FilePath::into_path)
        .transpose()
        .map_err(|e| internal(&e))
}

#[cfg(target_os = "android")]
pub(super) async fn pick_folder(app: &AppHandle) -> CommandResult<Option<std::path::PathBuf>> {
    use rs_pass_tauri_plugin::MobileExt as _;
    app.rs_pass()
        .pick_sync_folder()
        .await
        .map_err(|e| internal(&e))
}

/// iOS uses the iCloud Drive sync container.
#[cfg(target_os = "ios")]
pub(super) fn pick_folder(
    _: &AppHandle,
) -> std::future::Ready<CommandResult<Option<std::path::PathBuf>>> {
    std::future::ready(Ok(None))
}

pub(super) fn check_picker_generation(s: &Session, generation: u64) -> CommandResult<()> {
    if s.generation() != generation {
        return Err(ErrorCode::Locked.into());
    }
    Ok(())
}

pub(super) fn folder_display(folder: &std::path::Path) -> String {
    #[cfg(target_os = "android")]
    if rs_pass_sync_client::document_tree::is_document_tree(folder) {
        return rs_pass_sync_client::document_tree::name(folder)
            .ok()
            .filter(|name| !name.trim().is_empty())
            .unwrap_or_else(|| "Folder".to_owned());
    }
    folder.display().to_string()
}

pub(crate) fn join(
    s: &Session,
    password: &SecretString,
    secret_key: &SecretString,
) -> CommandResult<VaultsJoined> {
    let folder = s
        .sync
        .join_folder
        .lock()
        .map_err(|_| ErrorCode::Internal)?
        .clone()
        .ok_or(ErrorCode::NotFound)?;
    open_joined(s, secret_key, |path, key| {
        Vault::join_any(&folder, path, password, key)
    })?;
    // The first one is in place (counted as present); the others open with the account key.
    // This device is set up either way: Settings → Sync → "Get vaults from another device"
    // retries the rest.
    Ok(super::sharing::join::join_folder(s, &folder).unwrap_or_default())
}

pub(crate) fn join_server(
    s: &Session,
    server: &str,
    vault_id: &str,
    password: &SecretString,
    secret_key: &SecretString,
) -> CommandResult<()> {
    let id: VaultId = vault_id
        .trim()
        .parse()
        .map_err(|_| ErrorCode::InvalidInput)?;
    open_joined(s, secret_key, |path, key| {
        Vault::join_server(server.trim(), id, path, password, key)
    })
}

fn open_joined(
    s: &Session,
    secret_key: &SecretString,
    join: impl FnOnce(&std::path::Path, &SecretKey) -> rs_pass_vault::Result<Vault>,
) -> CommandResult<()> {
    let key = SecretKey::parse(secret_key.expose_secret())?;
    if let Some(dir) = s.vault_path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| internal(&e))?;
    }
    let vault = join(&s.vault_path, &key)?;
    super::vault::remember_key(s, vault.id(), &key);
    super::biometric::password_unlocked(s, vault.id());
    super::vault::open_account(s, vault);
    Ok(())
}

/// One sync run of `vault`. `Ok(None)` when nothing is attached. Records the outcome for the
/// status panel.
pub(crate) fn sync_once(s: &Session, vault: VaultId) -> CommandResult<Option<SyncResult>> {
    let round = s.sync.round(vault);
    let _round = crate::sync::guard(&round);
    // Deleted from this device (`vault_delete`) after the caller listed it: nothing to report.
    let generation = match s.with_vault_id(vault, |_| Ok(s.generation())) {
        Err(e) if e.code == ErrorCode::NotFound => return Ok(None),
        result => result?,
    };
    let result = rounds::run(s, vault);
    s.with_account(|account| {
        if s.generation() != generation {
            return Err(ErrorCode::Locked.into());
        }
        if account.vault(vault).is_none() {
            return Ok(None);
        }
        let result = at(Step::Sync, result);
        s.sync.record(vault, now(), &result);
        result
    })
}

/// P2P round through the vault's running endpoint; the lock is held only for the local
/// steps, peers are dialled without it.
pub(crate) fn p2p_round(s: &Session, vault: VaultId) -> CommandResult<SyncResult> {
    let report = direct_exchange(s, vault)?;
    s.with_vault_id(vault, |v| synced(v, &report))
}

fn direct_exchange(s: &Session, vault: VaultId) -> CommandResult<SyncReport> {
    let served = s.p2p.served(s, vault)?;
    let generation = s.generation();
    let round = s.with_vault_id(vault, |v| Ok(v.p2p_prepare()?))?;
    let fetched = round.exchange(&served.node)?;
    s.with_vault_id(vault, |v| {
        if s.generation() != generation {
            return Err(ErrorCode::Locked.into());
        }
        let report = v.p2p_finish(fetched)?;
        served.source.serve(v)?;
        Ok(report)
    })
}

pub(crate) fn status(s: &Session, vault: VaultId) -> CommandResult<SyncStatus> {
    let (folder, server, p2p, vault_id) = s.with_vault_id(vault, |v| {
        let p2p = if let Some(p) = v.sync_p2p()? {
            Some(P2pStatus {
                can_pair_device: v.eligible_for_device_pairing()?,
                relay: p.relay,
                mdns: p.mdns && rs_pass_sync_p2p::lan_discovery_supported(),
                id: p2p::hex(&v.p2p_id()),
            })
        } else {
            None
        };
        Ok((v.sync_folder()?, v.sync_server_label()?, p2p, v.id()))
    })?;
    let last = s.sync.last(vault);
    Ok(SyncStatus {
        folder: folder.as_deref().map(folder_display),
        server,
        p2p,
        vault_id: vault_id.to_string(),
        last_sync: last.at.map(iso),
        last_error: last.error,
        device_errors: last.device_errors,
        transport_errors: last.transport_errors,
        conflicts: last.conflicts,
    })
}

#[cfg(test)]
pub(crate) fn detach(s: &Session, vault: VaultId) -> CommandResult<SyncStatus> {
    detach_method(s, vault, None)
}

fn detach_method(
    s: &Session,
    vault: VaultId,
    method: Option<SyncMethod>,
) -> CommandResult<SyncStatus> {
    let round = s.sync.round(vault);
    let _guard = crate::sync::guard(&round);
    s.with_vault_id(vault, |v| {
        match method {
            Some(m) => v.sync_detach_method(m)?,
            None => v.sync_detach()?,
        }
        Ok(())
    })?;
    s.sync.forget(vault);
    if s.with_vault_id(vault, |v| Ok(v.sync_p2p()?.is_none()))? {
        s.p2p.stop(vault);
    }
    status(s, vault)
}

/// After a successful round: purge expired trash if the round reached the other side (only
/// then are other devices' restores merged), then the view.
pub(crate) fn synced(v: &mut Vault, report: &SyncReport) -> CommandResult<SyncResult> {
    let purged = if report.exchanged
        && report.errors.is_empty()
        && report.transport_errors.is_empty()
        && report.unreachable_peers == 0
    {
        v.purge_expired(now())?
    } else {
        0
    };
    Ok(SyncResult {
        purged: count(purged),
        ..view(v, report)?
    })
}

fn view(v: &Vault, report: &SyncReport) -> CommandResult<SyncResult> {
    let names: BTreeMap<ItemId, _> = v.list(Scope::All)?.into_iter().map(|t| (t.id, t)).collect();
    let vault_id = v.id().to_string();
    Ok(SyncResult {
        pushed: count(report.pushed),
        pulled: count(report.pulled),
        merged: count(report.merged),
        purged: 0,
        transport_errors: Vec::new(),
        conflicts: report
            .conflicts
            .iter()
            .map(|c| SyncConflictView {
                item: names.get(&c.item).map(|t| item_view::summary(t, &vault_id)),
                secret: c.secret,
                displaced_version: version_id(c.displaced_hlc),
                displaced_device: device_label(c.displaced_device),
            })
            .collect(),
        errors: report
            .errors
            .iter()
            .map(|(device, error)| SyncDeviceError {
                device: device_label(*device),
                error: CommandError::caused(ErrorCode::SyncFailed, error).at(Step::Sync),
            })
            .collect(),
    })
}

fn device_label(id: DeviceId) -> String {
    id.to_string()
}

fn version_id(hlc: Hlc) -> String {
    super::items::version_id(hlc)
}

fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {

    use secrecy::SecretString;

    use crate::commands::tests::{PASSWORD, login, personal, session};
    use crate::commands::{items, vault};
    use crate::error::{CommandResult, ErrorCode};
    use crate::item_view::ItemInput;

    #[test]
    fn second_device_joins_through_folder_edits_sync_back_until_revoked() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let shared = dir.path().join("shared");
        std::fs::create_dir(&shared).expect("shared dir");
        let password = SecretString::from(PASSWORD);

        let a_dir = tempfile::tempdir().expect("tempdir");
        let a = session(&a_dir);
        let kit = vault::create(&a, &password)?.emergency_kit;
        let id = items::create(&a, &login(Some("s3cret")))?;
        a.with_vault(|v| Ok(v.sync_attach(&shared)?))?;
        assert!(super::sync_once(&a, personal(&a))?.is_some_and(|r| r.pushed > 0));

        let b_dir = tempfile::tempdir().expect("tempdir");
        let b = session(&b_dir);
        *b.sync.join_folder.lock().expect("lock") = Some(shared);
        super::join(&b, &password, &SecretString::from(kit.secret_key))?;
        assert_eq!(items::reveal(&b, &id, "password")?.as_str(), "s3cret");
        items::update(
            &b,
            &id,
            &ItemInput {
                title: "From B".to_owned(),
                ..login(None)
            },
        )?;
        super::sync_once(&b, personal(&b))?;

        let pulled = super::sync_once(&a, personal(&a))?.expect("attached");
        assert!(pulled.pulled > 0);
        assert_eq!(items::get(&a, &id)?.title, "From B");
        let listed = super::devices::devices(&a, personal(&a))?;
        assert_eq!(listed.len(), 2);
        assert!(super::status(&a, personal(&a))?.last_sync.is_some());

        let b_id = listed
            .iter()
            .find(|d| !d.current)
            .expect("B")
            .id
            .parse()
            .expect("id");
        let wrong = super::devices::revoke(&a, personal(&a), b_id, &SecretString::from("nope"));
        assert_eq!(wrong.unwrap_err().code, ErrorCode::WrongPassword);
        let listed = super::devices::revoke(&a, personal(&a), b_id, &password)?;
        assert!(listed.iter().any(|d| d.revoked && !d.current));
        let refused = super::sync_once(&b, personal(&b)).unwrap_err();
        assert_eq!(refused.code, ErrorCode::DeviceRevoked);
        Ok(())
    }

    #[test]
    fn switching_folders_needs_detach_and_server_urls_are_checked() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        vault::create(&s, &SecretString::from(PASSWORD))?;
        s.with_vault(|v| Ok(v.sync_attach(dir.path())?))?;
        let busy = s.with_vault(|v| Ok(v.sync_attach(&dir.path().join("other"))?));
        assert_eq!(busy.unwrap_err().code, ErrorCode::AlreadyAttached);

        let detached = super::detach(&s, personal(&s))?;
        assert!(detached.folder.is_none() && detached.server.is_none());
        assert!(super::sync_once(&s, personal(&s))?.is_none());
        let plain = s.with_vault(|v| Ok(v.sync_attach_server("http://sync.test", None)?));
        assert_eq!(plain.unwrap_err().code, ErrorCode::InvalidServerUrl);
        Ok(())
    }

    #[test]
    fn server_join_rejects_a_malformed_vault_id() {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        let pw = SecretString::from(PASSWORD);
        let key = SecretString::from("RP1-AAAAA");
        let err = super::join_server(&s, "https://sync.test", "not-an-id", &pw, &key).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);
        assert!(!s.vault_path.exists());
    }
}
