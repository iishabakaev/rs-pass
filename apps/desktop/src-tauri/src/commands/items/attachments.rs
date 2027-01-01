//! Native pickers own the source and destination; the webview receives only metadata.
use rs_pass_diagnostics::Step;
use rs_pass_model::{SecretBytes, read_attachment};
use tauri::AppHandle;
use tauri_plugin_dialog::{DialogExt as _, FilePath};

use super::{ItemKey, blocking, guarded_secret, mark_used};
#[cfg(mobile)]
use crate::error::internal;
use crate::error::{CommandResult, ErrorCode, command};
use crate::state::Session;

#[tauri::command]
#[specta::specta]
pub async fn item_attachment_add(app: AppHandle, id: String) -> CommandResult<bool> {
    command(Step::Edit, async {
        let id = ItemKey::parse(&id)?;
        let handle = app.clone();
        blocking(app, move |s| {
            let session = generation(s, id, None)?;
            let Some(file) = handle.dialog().file().blocking_pick_file() else {
                return Ok(false);
            };
            let (name, data) = read_picked(&handle, file)?;
            id.with(s, |vault, id| {
                current(s, session)?;
                Ok(vault.add_attachment(id, name, data)?)
            })?;
            Ok(true)
        })
        .await
    })
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn item_attachment_remove(app: AppHandle, id: String, name: String) -> CommandResult<()> {
    command(Step::Edit, async {
        let id = ItemKey::parse(&id)?;
        blocking(app, move |s| {
            id.with(s, |v, id| Ok(v.remove_attachment(id, &name)?))
        })
        .await
    })
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn item_attachment_save(app: AppHandle, id: String, name: String) -> CommandResult<bool> {
    command(Step::Get, async {
        let id = ItemKey::parse(&id)?;
        let handle = app.clone();
        let (session, target, name) = blocking(app.clone(), move |s| {
            let session = generation(s, id, Some(&name))?;
            Ok((session, destination(&handle, &name)?, name))
        })
        .await?;
        let Some(target) = target else {
            return Ok(false);
        };
        let handle = app.clone();
        let result = guarded_secret(app.clone(), id.item, move |s| {
            id.with(s, |v, id| {
                current(s, session)?;
                let item = v.get(id)?;
                if item.deleted_at.is_some() {
                    return Err(ErrorCode::InvalidInput.into());
                }
                let data = item.attachments.get(&name).ok_or(ErrorCode::NotFound)?;
                write_picked(&handle, &target, &name, data.expose())
            })?;
            mark_used(s, id);
            Ok(true)
        })
        .await;
        super::ask_reauth_on_limit(&app, result)
    })
    .await
}

fn generation(s: &Session, id: ItemKey, file: Option<&str>) -> CommandResult<u64> {
    id.with(s, |v, id| {
        let item = v.get(id)?;
        if item.deleted_at.is_some()
            || file.is_some_and(|name| item.attachments.get(name).is_none())
        {
            return Err(ErrorCode::NotFound.into());
        }
        Ok(s.generation())
    })
}

fn current(s: &Session, generation: u64) -> CommandResult<()> {
    if s.generation() != generation {
        return Err(ErrorCode::Locked.into());
    }
    Ok(())
}

fn read_error(e: &std::io::Error) -> ErrorCode {
    if e.get_ref()
        .and_then(|e| e.downcast_ref::<rs_pass_model::AttachmentError>())
        == Some(&rs_pass_model::AttachmentError::Limit)
    {
        ErrorCode::AttachmentLimit
    } else {
        ErrorCode::UnsupportedFile
    }
}

#[cfg(not(target_os = "android"))]
fn read_picked(_app: &AppHandle, file: FilePath) -> CommandResult<(String, SecretBytes)> {
    let path = file.into_path().map_err(|_| ErrorCode::UnsupportedFile)?;
    let data = std::fs::File::open(&path).and_then(read_attachment);
    #[cfg(target_os = "ios")]
    crate::commands::transfer::picked::remove_picker_copy(&path);
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(ErrorCode::UnsupportedFile)?;
    Ok((name.to_owned(), data.map_err(|e| read_error(&e))?))
}

#[cfg(target_os = "android")]
fn read_picked(app: &AppHandle, file: FilePath) -> CommandResult<(String, SecretBytes)> {
    use rs_pass_tauri_plugin::MobileExt as _;
    let FilePath::Url(uri) = file else {
        return Err(ErrorCode::UnsupportedFile.into());
    };
    let (name, source) = app
        .rs_pass()
        .import_file(uri.as_str())
        .map_err(|e| internal(&e))?;
    Ok((name, read_attachment(source).map_err(|e| read_error(&e))?))
}

#[cfg(desktop)]
type Destination = std::path::PathBuf;
#[cfg(target_os = "android")]
type Destination = url::Url;
#[cfg(target_os = "ios")]
type Destination = rs_pass_tauri_plugin::AttachmentFolder<tauri::Wry>;

#[cfg(not(target_os = "ios"))]
fn destination(app: &AppHandle, name: &str) -> CommandResult<Option<Destination>> {
    app.dialog()
        .file()
        .set_file_name(name)
        .blocking_save_file()
        .map(|path| {
            #[cfg(desktop)]
            {
                path.into_path()
                    .map_err(|_| ErrorCode::UnsupportedFile.into())
            }
            #[cfg(target_os = "android")]
            {
                match path {
                    FilePath::Url(uri) if uri.scheme() == "content" => Ok(uri),
                    _ => Err(ErrorCode::UnsupportedFile.into()),
                }
            }
        })
        .transpose()
}

#[cfg(target_os = "ios")]
fn destination(app: &AppHandle, _name: &str) -> CommandResult<Option<Destination>> {
    use rs_pass_tauri_plugin::MobileExt as _;
    app.rs_pass().attachment_folder().map_err(|e| internal(&e))
}

#[cfg(desktop)]
fn write_picked(
    _app: &AppHandle,
    target: &Destination,
    _name: &str,
    bytes: &[u8],
) -> CommandResult<()> {
    crate::commands::transfer::write_new(target, bytes)
}

#[cfg(target_os = "ios")]
fn write_picked(
    _app: &AppHandle,
    target: &Destination,
    name: &str,
    bytes: &[u8],
) -> CommandResult<()> {
    crate::commands::transfer::write_new(&target.path.join(name), bytes)
}

#[cfg(target_os = "android")]
fn write_picked(
    app: &AppHandle,
    target: &Destination,
    _name: &str,
    bytes: &[u8],
) -> CommandResult<()> {
    use rs_pass_tauri_plugin::MobileExt as _;
    use std::io::Write as _;
    app.rs_pass()
        .attachment_output(target.as_str())
        .map_err(|e| internal(&e))?
        .write_all(bytes)
        .map_err(|e| internal(&e))
}
