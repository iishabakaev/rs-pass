//! Native import picker reads. Document URIs and plaintext stay outside the webview.

use tauri::AppHandle;
use tauri_plugin_dialog::FilePath;

use super::FileBytes;
use crate::error::CommandResult;

#[cfg(not(target_os = "android"))]
pub(super) fn read_picked(
    _app: &AppHandle,
    picked: Option<FilePath>,
) -> CommandResult<Option<(String, FileBytes)>> {
    let Some(path) = super::local_path(picked)? else {
        return Ok(None);
    };
    let bytes = super::read(&path);
    #[cfg(target_os = "ios")]
    remove_picker_copy(&path);
    Ok(Some((super::file_name(&path), bytes?)))
}

#[cfg(target_os = "android")]
pub(super) fn read_picked(
    app: &AppHandle,
    picked: Option<FilePath>,
) -> CommandResult<Option<(String, FileBytes)>> {
    android_document(app, picked, 256 * 1024 * 1024)
}

#[cfg(target_os = "android")]
fn android_document(
    app: &AppHandle,
    picked: Option<FilePath>,
    limit: u64,
) -> CommandResult<Option<(String, FileBytes)>> {
    use rs_pass_tauri_plugin::MobileExt as _;
    content_document(picked, limit, |uri| {
        app.rs_pass()
            .import_file(uri)
            .map_err(|e| crate::error::internal(&e))
    })
}

#[cfg(any(target_os = "android", test))]
pub(in crate::commands) fn content_document(
    picked: Option<FilePath>,
    limit: u64,
    open: impl FnOnce(&str) -> CommandResult<(String, std::fs::File)>,
) -> CommandResult<Option<(String, FileBytes)>> {
    let Some(picked) = picked else {
        return Ok(None);
    };
    let FilePath::Url(uri) = picked else {
        return Err(crate::error::ErrorCode::UnsupportedFile.into());
    };
    if uri.scheme() != "content" {
        return Err(crate::error::ErrorCode::UnsupportedFile.into());
    }
    let (name, file) = open(uri.as_str())?;
    Ok(Some((name, read_document(file, limit)?)))
}

pub(in crate::commands) fn read_screenshot(
    app: &AppHandle,
    picked: Option<FilePath>,
    limit: u64,
) -> CommandResult<Option<FileBytes>> {
    #[cfg(target_os = "android")]
    let result = android_document(app, picked, limit).map(|picked| picked.map(|(_, bytes)| bytes));
    #[cfg(not(target_os = "android"))]
    let result = {
        let _ = app;
        let tmp = cfg!(target_os = "ios").then(std::env::temp_dir);
        local_screenshot(picked, limit, tmp.as_deref())
    };
    result.map_err(|error| {
        if error.code == crate::error::ErrorCode::UnsupportedFile {
            crate::error::ErrorCode::NoQrCode.into()
        } else {
            error
        }
    })
}

#[cfg(any(not(target_os = "android"), test))]
pub(in crate::commands) fn local_screenshot(
    picked: Option<FilePath>,
    limit: u64,
    copy_dir: Option<&std::path::Path>,
) -> CommandResult<Option<FileBytes>> {
    let Some(path) = super::local_path(picked)? else {
        return Ok(None);
    };
    let bytes = std::fs::File::open(&path)
        .map_err(|e| crate::error::internal(&e))
        .and_then(|file| read_document(file, limit));
    if let Some(dir) = copy_dir {
        remove_copy_in(&path, dir);
    }
    bytes.map(Some)
}

fn read_document(reader: impl std::io::Read, limit: u64) -> CommandResult<FileBytes> {
    use std::io::Read as _;

    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    reader
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| crate::error::internal(&e))?;
    if bytes.len() as u64 > limit {
        return Err(crate::error::ErrorCode::UnsupportedFile.into());
    }
    Ok(bytes)
}

/// The iOS picker hands over a plaintext copy in the app's tmp directory (`asCopy`).
#[cfg(target_os = "ios")]
pub(in crate::commands) fn remove_picker_copy(path: &std::path::Path) {
    remove_copy_in(path, &std::env::temp_dir());
}

#[cfg(any(not(target_os = "android"), test))]
fn remove_copy_in(path: &std::path::Path, directory: &std::path::Path) {
    let canonical = |p: &std::path::Path| std::fs::canonicalize(p).ok();
    let removed = match (canonical(path), canonical(directory)) {
        (Some(file), Some(tmp)) if file.starts_with(&tmp) && !path.is_symlink() => {
            std::fs::remove_file(path).is_ok()
        }
        _ => false,
    };
    if !removed {
        tracing::warn!("picked temporary copy not removed");
    }
}

#[cfg(test)]
mod tests {
    struct Unreadable;

    impl std::io::Read for Unreadable {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::PermissionDenied.into())
        }
    }

    #[test]
    fn document_stream_refuses_over_limit_input_without_relying_on_metadata() {
        let bytes = b"name,url,username,password\n";
        assert_eq!(
            &**super::read_document(&bytes[..], bytes.len() as u64).unwrap(),
            bytes
        );
        let error = super::read_document(&bytes[..], 8).unwrap_err();
        assert_eq!(error.code, crate::error::ErrorCode::UnsupportedFile);
        assert!(super::read_document(Unreadable, 8).is_err());
    }
}
