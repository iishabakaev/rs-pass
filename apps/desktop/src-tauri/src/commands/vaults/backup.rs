//! Settings → Vaults: back up one vault file, restore a backup (`docs/product/desktop.md`
//! § Vaults, `rs_pass_vault::backup`). Files are picked in Rust; the webview never sees paths
//! it did not get back from here.

use std::path::{Path, PathBuf};

use rs_pass_diagnostics::Step;
use rs_pass_model::VaultId;
use rs_pass_vault::{SyncMethod, Vault};
use secrecy::SecretString;
use serde::Serialize;
use specta::Type;
use tauri::{AppHandle, Manager as _};
use tauri_plugin_dialog::{DialogExt, FilePath};

use crate::commands::blocking;
use crate::error::{CommandError, CommandResult, ErrorCode, command, internal};
use crate::item_view::parse_vault_id;
use crate::state::Session;

#[derive(Debug, Serialize, Type)]
pub struct Restored {
    pub vault_id: String,
    /// Local name of the restored vault.
    pub name: String,
    /// Where the replaced file was kept (`<file>.before-restore`), if there was one.
    pub kept: Option<String>,
    pub status: RestoreStatus,
}

#[derive(Debug, PartialEq, Eq, Serialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum RestorePhase {
    Local,
    Pending,
    WaitingForPeer,
    Checked,
}

#[derive(Debug, Serialize, Type)]
pub struct RestoreStatus {
    pub phase: RestorePhase,
    /// Other logs or transports can fail even after this device's history was checked.
    pub has_errors: bool,
}

/// Re-read after sync, including rounds that did not change any items.
#[tauri::command]
#[specta::specta]
pub async fn vault_restore_status(app: AppHandle, vault: String) -> CommandResult<RestoreStatus> {
    command(Step::Backup, async {
        let id = parse_vault_id(&vault)?;
        blocking(app, move |s| status(s, id)).await
    })
    .await
}

fn status(s: &Session, id: VaultId) -> CommandResult<RestoreStatus> {
    s.with_vault_id(id, |v| {
        let pending = v.restore_pending()?;
        let last = s.sync.last(id);
        let phase = if pending.contains(&SyncMethod::Direct) {
            RestorePhase::WaitingForPeer
        } else if !pending.is_empty() {
            RestorePhase::Pending
        } else if !v.syncs()? {
            RestorePhase::Local
        } else if last.at.is_none() {
            RestorePhase::Pending
        } else {
            RestorePhase::Checked
        };
        Ok(RestoreStatus {
            phase,
            has_errors: last.error.is_some()
                || !last.device_errors.is_empty()
                || !last.transport_errors.is_empty(),
        })
    })
}

fn file_error(error: rs_pass_vault::Error) -> CommandError {
    match error {
        rs_pass_vault::Error::Exists(_) => ErrorCode::FileExists.into(),
        other => other.into(),
    }
}

/// Consistent copy of `vault`'s file to a file the user picks (still encrypted); its name, or
/// `None` if cancelled.
#[tauri::command]
#[specta::specta]
pub async fn vault_backup(app: AppHandle, vault: String) -> CommandResult<Option<String>> {
    command(Step::Backup, async {
        let id = parse_vault_id(&vault)?;
        let (source, name) = blocking(app.clone(), move |s| {
            let name = s.with_vault_id(id, |v| Ok(v.name()?))?;
            Ok((vault_file(s, id), name))
        })
        .await?;
        let date = jiff::Zoned::now().date();
        let picked = app
            .dialog()
            .file()
            .set_file_name(format!("{name} {date}.rspass"))
            .add_filter("rs-pass vault", &["rspass"])
            .blocking_save_file();
        let Some(to) = local(picked)? else {
            return Ok(None);
        };
        rs_pass_vault::backup(&source, &to).map_err(file_error)?;
        Ok(to.file_name().map(|n| n.to_string_lossy().into_owned()))
    })
    .await
}

/// Puts a backup file the user picks in place of the vault it belongs to. Takes the master
/// password; the session locks for the swap and unlocks again, then syncs.
#[tauri::command]
#[specta::specta]
pub async fn vault_restore(
    app: AppHandle,
    master_password: String,
) -> CommandResult<Option<Restored>> {
    command(Step::Backup, async {
        let master = SecretString::from(master_password);
        let generation = app.state::<Session>().generation();
        blocking(app.clone(), move |s| s.verify_password(&master)).await?;
        let picked = app
            .dialog()
            .file()
            .add_filter("rs-pass vault", &["rspass"])
            .blocking_pick_file();
        let Some(from) = local(picked)? else {
            return Ok(None);
        };
        let restored = blocking(app.clone(), move |s| restore(s, &from, generation)).await?;
        // Only the lock and reopen for this swap may have changed the session.
        if app.state::<Session>().generation() != generation.wrapping_add(2) {
            return Err(ErrorCode::Locked.into());
        }
        crate::sync::after_unlock(&app);
        Ok(Some(restored))
    })
    .await
}

fn restore(s: &Session, from: &Path, generation: u64) -> CommandResult<Restored> {
    if s.generation() != generation {
        return Err(ErrorCode::Locked.into());
    }
    let backup = Vault::peek(from).map_err(|_| ErrorCode::InvalidInput)?;
    let personal = Vault::peek(&s.vault_path)?;
    if backup.account != personal.account {
        return Err(ErrorCode::InvalidInput.into());
    }
    let to = if backup.id == personal.id {
        s.vault_path.clone()
    } else {
        rs_pass_vault::vault_path_in(&s.data_dir, backup.id)
    };
    let key = s.with_account(|a| {
        if s.generation() != generation {
            return Err(ErrorCode::Locked.into());
        }
        Ok(rs_pass_crypto::Kek::from_bytes(&a.kek().to_bytes()))
    })?;
    if !s.lock() {
        return Err(ErrorCode::Locked.into());
    }
    let put = s.initialize_account(|| {
        if s.generation() != generation.wrapping_add(1) {
            return Err(ErrorCode::Locked.into());
        }
        let put = backup.restore_with_key(&to, &key);
        let account = crate::commands::vault::open_with_key(s, &key)?;
        crate::commands::biometric::password_unlocked(s, personal.id);
        Ok((account, put))
    })?;
    let kept = put.map_err(file_error)?;
    Ok(Restored {
        vault_id: backup.id.to_string(),
        name: s.with_vault_id(backup.id, |v| Ok(v.name()?))?,
        kept: kept.map(|p| p.display().to_string()),
        status: status(s, backup.id)?,
    })
}

fn vault_file(s: &Session, id: VaultId) -> PathBuf {
    if Vault::peek_id(&s.vault_path).is_ok_and(|p| p == id) {
        s.vault_path.clone()
    } else {
        rs_pass_vault::vault_path_in(&s.data_dir, id)
    }
}

fn local(picked: Option<FilePath>) -> CommandResult<Option<PathBuf>> {
    picked
        .map(FilePath::into_path)
        .transpose()
        .map_err(|e| internal(&e))
}

#[cfg(test)]
mod tests {
    use rs_pass_vault::{P2pSettings, PeerAddr, Vault, VaultSource};
    use secrecy::SecretString;

    use super::{RestorePhase, status};
    use crate::commands::tests::{PASSWORD, login, personal, server, session};
    use crate::commands::{items, sync, vault, vaults};
    use crate::error::{CommandResult, ErrorCode};
    use crate::item_view::ItemFilter;

    #[test]
    fn restored_direct_vault_waits_for_a_paired_device() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        let pw = SecretString::from(PASSWORD);
        vault::create(&s, &pw)?;
        let id = personal(&s);
        let key = s.key_store.load(id)?.expect("test key");
        let settings = P2pSettings::default();
        let peer = s.with_vault(|v| {
            v.sync_attach_p2p(&settings)?;
            let (mut peer, _) = Vault::join_p2p(
                &v.pairing_package(&key)?,
                id,
                PeerAddr {
                    id: v.p2p_id(),
                    addrs: vec![],
                    relay: None,
                },
                &dir.path().join("peer"),
                &pw,
                &settings,
            )?;
            v.add_paired_device(&peer.own_cert_cbor()?)?;
            v.sync_now()?;
            let node = v.start_p2p_node(&VaultSource::new())?;
            peer.add_p2p_peer(node.addr())?;
            let first = peer.sync_now()?;
            node.shutdown();
            assert!(first.exchanged);
            Ok(peer)
        })?;
        let copy = dir.path().join("copy");
        rs_pass_vault::backup(&s.vault_path, &copy)?;
        let restored = super::restore(&s, &copy, s.generation())?;
        assert!(s.with_vault(|v| Ok(v.sync_recovering()?))?);
        assert_eq!(restored.status.phase, RestorePhase::WaitingForPeer);
        let report = s.with_vault(|v| Ok(v.sync_now()?))?;
        assert!(!report.exchanged);
        assert_eq!(report.unreachable_peers, 1);
        assert_eq!(status(&s, id)?.phase, RestorePhase::WaitingForPeer);
        let node = peer.start_p2p_node(&VaultSource::new())?;
        s.with_vault(|v| Ok(v.add_p2p_peer(node.addr())?))?;
        let result = sync::sync_once(&s, id);
        node.shutdown();
        result?.expect("direct sync");
        let checked = status(&s, id)?;
        assert_eq!(checked.phase, RestorePhase::Checked);
        assert!(!checked.has_errors);
        s.lock();
        Ok(())
    }

    #[test]
    fn sync_replays_a_shared_deletion_but_the_kept_file_retains_a_local_edit() -> CommandResult<()>
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let remote = server(&dir);
        let s = session(&dir);
        let pw = SecretString::from(PASSWORD);
        vault::create(&s, &pw)?;
        let id = personal(&s);
        let deleted = items::create(&s, &login(None))?.parse().expect("id");
        let edited = items::create(&s, &login(None))?.parse().expect("id");
        s.with_vault(|v| Ok(v.sync_attach_server(&remote.url, None)?))?;
        sync::sync_once(&s, id)?;
        let copy = dir.path().join("copy");
        rs_pass_vault::backup(&s.vault_path, &copy)?;
        s.with_vault(|v| {
            v.trash(deleted)?;
            Ok(v.purge(deleted)?)
        })?;
        sync::sync_once(&s, id)?;
        s.with_vault(|v| {
            let mut item = v.get(edited)?;
            item.title = "local edit".into();
            v.put(item)?;
            Ok(())
        })?;

        let result = super::restore(&s, &copy, s.generation())?;
        assert_eq!(result.status.phase, RestorePhase::Pending);
        assert!(
            !serde_json::to_string(&result)
                .expect("IPC")
                .contains(&remote.url)
        );
        s.with_vault(|v| {
            assert!(v.get(deleted).is_ok());
            assert_ne!(v.get(edited)?.title, "local edit");
            let kept = Vault::unlock_with_key(
                std::path::Path::new(result.kept.as_ref().expect("kept")),
                v.kek(),
            )?;
            assert_eq!(kept.get(edited)?.title, "local edit");
            Ok(())
        })?;
        let round = sync::sync_once(&s, id)?.expect("sync");
        assert_eq!(round.pushed, 0);
        let checked = status(&s, id)?;
        assert_eq!(checked.phase, RestorePhase::Checked);
        assert!(!checked.has_errors);
        s.with_vault(|v| {
            assert!(matches!(
                v.get(deleted),
                Err(rs_pass_vault::Error::NotFound(_))
            ));
            assert_ne!(v.get(edited)?.title, "local edit");
            Ok(())
        })?;
        assert_eq!(sync::sync_once(&s, id)?.expect("retry").pushed, 0);
        Ok(())
    }

    #[test]
    fn stale_picker_and_occupied_archive_leave_the_current_session_usable() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        let pw = SecretString::from(PASSWORD);
        vault::create(&s, &pw)?;
        let id = personal(&s);
        let copy = dir.path().join("copy");
        rs_pass_vault::backup(&s.vault_path, &copy)?;
        let added = items::create(&s, &login(None))?.parse().expect("id");
        let prior = s.generation();
        s.lock();
        assert_eq!(status(&s, id).unwrap_err().code, ErrorCode::Locked);
        vault::unlock(&s, &pw, None)?;
        assert_eq!(
            super::restore(&s, &copy, prior).unwrap_err().code,
            ErrorCode::Locked
        );
        let kept = rs_pass_vault::before_restore(&s.vault_path);
        assert!(!kept.exists());
        std::fs::write(&kept, b"prior copy").expect("occupy the archive name");
        let error = super::restore(&s, &copy, s.generation()).unwrap_err();
        assert_eq!(error.code, ErrorCode::FileExists);
        assert_eq!(std::fs::read(&kept).expect("archive"), b"prior copy");
        s.with_vault_id(id, |v| {
            v.get(added)?;
            Ok(())
        })
    }

    #[test]
    fn pending_check_survives_an_unavailable_folder_and_reports_a_partial_round()
    -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        let pw = SecretString::from(PASSWORD);
        vault::create(&s, &pw)?;
        let id = personal(&s);
        let folder = dir.path().join("sync");
        let offline = dir.path().join("offline");
        s.with_vault(|v| Ok(v.sync_attach(&folder)?))?;
        sync::sync_once(&s, id)?;
        let copy = dir.path().join("copy");
        rs_pass_vault::backup(&s.vault_path, &copy)?;
        super::restore(&s, &copy, s.generation())?;
        std::fs::rename(&folder, &offline).expect("hide folder");
        std::fs::write(&folder, b"offline").expect("block folder");
        assert!(sync::sync_once(&s, id).is_err());
        let failed = status(&s, id)?;
        assert_eq!(failed.phase, RestorePhase::Pending);
        assert!(failed.has_errors);
        std::fs::remove_file(&folder).expect("unblock folder");
        std::fs::rename(&offline, &folder).expect("reconnect");
        let mut partial = sync::sync_once(&s, id)?.expect("retry");
        partial.errors.push(sync::SyncDeviceError {
            device: "peer".into(),
            error: ErrorCode::SyncFailed.into(),
        });
        s.sync
            .record(id, crate::item_view::now(), &Ok(Some(partial)));
        let checked = status(&s, id)?;
        assert_eq!(checked.phase, RestorePhase::Checked);
        assert!(checked.has_errors);
        sync::sync_once(&s, id)?;
        assert!(!status(&s, id)?.has_errors);
        Ok(())
    }

    #[test]
    fn restore_puts_the_backup_back_and_keeps_the_replaced_file() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        let pw = SecretString::from(PASSWORD);
        vault::create(&s, &pw)?;
        let work = vaults::add(&s, "Work")?.id;
        items::create_in(&s, &login(Some("one")), Some(&work))?;
        let id = work.parse().expect("id");
        let backup = dir.path().join("work.rspass");
        rs_pass_vault::backup(&super::vault_file(&s, id), &backup)?;
        items::create_in(&s, &login(Some("two")), Some(&work))?;

        let restored = super::restore(&s, &backup, s.generation())?;
        assert_eq!(restored.name, "Work");
        assert_eq!(restored.status.phase, RestorePhase::Local);
        let kept = restored.kept.expect("kept file");
        assert!(kept.ends_with(".before-restore") && std::path::Path::new(&kept).exists());
        let in_work = ItemFilter {
            vault: Some(work.clone()),
            ..ItemFilter::default()
        };
        assert_eq!(
            items::list(&s, &in_work)?.len(),
            1,
            "the state of the backup"
        );
        assert!(s.is_unlocked());
        Ok(())
    }
}
