//! Settings → Browser extension: host manifests, the bundled extension folder, paired extensions.

use std::path::{Path, PathBuf};

use rs_pass_diagnostics::Step;
use serde::Serialize;
use specta::Type;
use tauri::{AppHandle, Manager as _};
use tauri_plugin_opener::OpenerExt as _;

use super::blocking;
use crate::error::{CommandResult, ErrorCode, command, internal};
use crate::item_view::iso;
use crate::native_hosts::{self, BrowserFamily};
use crate::prefs::PairedExtension;
use crate::state::Session;

#[derive(Debug, Serialize, Type)]
pub struct PairedExtensionView {
    /// Identifies the installation for `extension_unpair`.
    pub id: String,
    pub origin: String,
    pub browser: String,
    pub paired_at: String,
}

#[derive(Debug, Serialize, Type)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent facts shown in Settings"
)]
pub struct ExtensionSettings {
    /// Host manifests can be installed on this OS.
    pub supported: bool,
    /// `rs-pass-native-host` found next to the app.
    pub host_found: bool,
    /// The app could not open the local socket the extension connects to.
    pub bridge_failed: bool,
    pub chromium: bool,
    pub firefox: bool,
    pub paired: Vec<PairedExtensionView>,
}

#[tauri::command]
#[specta::specta]
pub async fn extension_settings(app: AppHandle) -> CommandResult<ExtensionSettings> {
    command(Step::Settings, async {
        blocking(app, |s| Ok(settings(s))).await
    })
    .await
}

/// Installs or removes the native messaging host for a browser family.
#[tauri::command]
#[specta::specta]
pub async fn extension_install(
    app: AppHandle,
    family: BrowserFamily,
    enabled: bool,
) -> CommandResult<ExtensionSettings> {
    command(Step::Settings, async {
        blocking(app, move |s| {
            let home = home()?;
            if enabled {
                let host = native_hosts::host_binary().ok_or(ErrorCode::HostMissing)?;
                native_hosts::install(&home, family, &host).map_err(|e| internal(&e))?;
            } else {
                native_hosts::uninstall(&home, family).map_err(|e| internal(&e))?;
            }
            Ok(settings(s))
        })
        .await
    })
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn extension_unpair(app: AppHandle, id: String) -> CommandResult<ExtensionSettings> {
    command(Step::Settings, async {
        blocking(app, move |s| {
            s.prefs.update(|p| {
                p.extension_origins
                    .retain(|e| e.is_valid() && e.token_hash != id);
            })?;
            s.extension_diagnostics.remove(&id);
            Ok(settings(s))
        })
        .await
    })
    .await
}

fn home() -> CommandResult<PathBuf> {
    directories::BaseDirs::new()
        .map(|d| d.home_dir().to_path_buf())
        .ok_or_else(|| ErrorCode::Internal.into())
}

fn settings(s: &Session) -> ExtensionSettings {
    let home = home().ok();
    let installed = |family| {
        home.as_deref()
            .is_some_and(|h| native_hosts::installed(h, family))
    };
    ExtensionSettings {
        supported: native_hosts::supported(),
        host_found: native_hosts::host_binary().is_some(),
        bridge_failed: crate::bridge::failed(),
        chromium: installed(BrowserFamily::Chromium),
        firefox: installed(BrowserFamily::Firefox),
        paired: s
            .prefs
            .get()
            .extension_origins
            .into_iter()
            .filter(PairedExtension::is_valid)
            .map(|e| PairedExtensionView {
                id: e.token_hash,
                origin: e.origin,
                browser: e.browser,
                paired_at: iso(rs_pass_model::Timestamp(e.paired_at)),
            })
            .collect(),
    }
}

/// The selected browser's unpacked extension shipped in release bundles; `null` when absent.
#[tauri::command]
#[specta::specta]
#[expect(
    clippy::needless_pass_by_value,
    reason = "Tauri passes the handle by value"
)]
pub fn extension_folder(app: AppHandle, family: BrowserFamily) -> Option<String> {
    let resources = app.path().resource_dir().ok()?;
    installed_extension_dir(&resources, family).map(|dir| dir.display().to_string())
}

/// Mozilla-signed Firefox package prepared by the release tooling, when bundled.
#[tauri::command]
#[specta::specta]
pub async fn extension_firefox_package(app: AppHandle) -> Option<String> {
    tauri::async_runtime::spawn_blocking(move || {
        let resources = app.path().resource_dir().ok()?;
        bundled_firefox_package(&resources).map(|file| file.display().to_string())
    })
    .await
    .ok()
    .flatten()
}

/// Shows that folder in the file manager.
#[tauri::command]
#[specta::specta]
#[expect(
    clippy::needless_pass_by_value,
    reason = "Tauri passes the handle by value"
)]
pub fn extension_show_folder(app: AppHandle, family: BrowserFamily) -> CommandResult<()> {
    crate::error::at(
        Step::Settings,
        (|| {
            let dir = app
                .path()
                .resource_dir()
                .ok()
                .and_then(|resources| installed_extension_dir(&resources, family))
                .ok_or(ErrorCode::NotFound)?;
            app.opener()
                .reveal_item_in_dir(dir)
                .map_err(|e| internal(&e))
        })(),
    )
}

fn installed_extension_dir(resources: &Path, family: BrowserFamily) -> Option<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        let data = std::env::var_os("APPIMAGE").map(|_| crate::data_dir());
        extension_dir(resources, family, data.as_deref())
    }
    #[cfg(not(target_os = "linux"))]
    bundled_extension_dir(resources, family)
}

#[cfg(any(target_os = "linux", all(test, target_os = "macos")))]
fn extension_dir(resources: &Path, family: BrowserFamily, data: Option<&Path>) -> Option<PathBuf> {
    let source = bundled_extension_dir(resources, family)?;
    match (data, family) {
        (Some(data), BrowserFamily::Chromium) => publish_chromium(&source, data).ok(),
        _ => Some(source),
    }
}

#[cfg(any(target_os = "linux", all(test, target_os = "macos")))]
fn publish_chromium(source: &Path, data: &Path) -> std::io::Result<PathBuf> {
    use rustix::fs::{CWD, RenameFlags, renameat_with};
    use std::{fs, io};

    fn copy_tree(from: &Path, to: &Path) -> io::Result<()> {
        fs::create_dir(to)?;
        for entry in fs::read_dir(from)? {
            let entry = entry?;
            let dest = to.join(entry.file_name());
            let kind = entry.file_type()?;
            if kind.is_dir() {
                copy_tree(&entry.path(), &dest)?;
            } else if kind.is_file() {
                fs::copy(entry.path(), dest)?;
            } else {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
        Ok(())
    }

    let root = data.join("extension");
    fs::create_dir_all(&root)?;
    let installed = root.join("chrome");
    let stage = tempfile::tempdir_in(&root)?;
    let next = stage.path().join("chrome");
    copy_tree(source, &next)?;
    // Chromium can reopen this path during an update. Swap only complete trees.
    if installed.try_exists()? {
        renameat_with(CWD, &next, CWD, &installed, RenameFlags::EXCHANGE)?;
    } else {
        fs::rename(next, &installed)?;
    }
    Ok(installed)
}

fn bundled_extension_dir(resources: &Path, family: BrowserFamily) -> Option<PathBuf> {
    let browser = match family {
        BrowserFamily::Chromium => "chrome",
        BrowserFamily::Firefox => "firefox",
    };
    let dir = resources.join("extension").join(browser);
    dir.join("manifest.json").is_file().then_some(dir)
}

fn bundled_firefox_package(resources: &Path) -> Option<PathBuf> {
    let file = bundled_extension_dir(resources, BrowserFamily::Firefox)?.join("rs-pass.xpi");
    file.is_file().then_some(file)
}

#[cfg(test)]
mod tests {
    use super::{BrowserFamily, bundled_extension_dir, bundled_firefox_package};

    #[test]
    fn bundled_extensions_require_the_selected_browsers_own_manifest() {
        let resources = tempfile::tempdir().expect("resources");
        let chrome = resources.path().join("extension/chrome");
        let firefox = resources.path().join("extension/firefox");
        for dir in [&chrome, &firefox] {
            std::fs::create_dir_all(dir).expect("extension folder");
        }
        assert!(bundled_extension_dir(resources.path(), BrowserFamily::Chromium).is_none());
        std::fs::write(chrome.join("manifest.json"), "{}").expect("Chrome manifest");
        assert_eq!(
            bundled_extension_dir(resources.path(), BrowserFamily::Chromium),
            Some(chrome.clone())
        );
        assert!(bundled_extension_dir(resources.path(), BrowserFamily::Firefox).is_none());
        assert!(bundled_firefox_package(resources.path()).is_none());
        std::fs::write(firefox.join("manifest.json"), "{}").expect("Firefox manifest");
        assert_eq!(
            bundled_extension_dir(resources.path(), BrowserFamily::Firefox),
            Some(firefox.clone())
        );
        assert!(bundled_firefox_package(resources.path()).is_none());
        let package = firefox.join("rs-pass.xpi");
        std::fs::write(&package, "signed package fixture").expect("Firefox package");
        assert_eq!(bundled_firefox_package(resources.path()), Some(package));
        std::fs::remove_file(firefox.join("manifest.json")).expect("remove Firefox manifest");
        assert!(bundled_extension_dir(resources.path(), BrowserFamily::Firefox).is_none());
        assert!(bundled_firefox_package(resources.path()).is_none());
        assert_eq!(
            bundled_extension_dir(resources.path(), BrowserFamily::Chromium),
            Some(chrome)
        );
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
#[test]
fn appimage_chromium_replaces_the_whole_unpacked_tree_at_a_stable_path() -> std::io::Result<()> {
    use std::fs;
    let data = tempfile::tempdir()?;
    let install = |name: &str| -> std::io::Result<_> {
        let mount = tempfile::tempdir()?;
        let source = mount.path().join("extension/chrome");
        fs::create_dir_all(source.join("scripts"))?;
        fs::write(source.join("manifest.json"), name)?;
        fs::write(source.join("scripts").join(name), name)?;
        let result = extension_dir(mount.path(), BrowserFamily::Chromium, Some(data.path()))
            .expect("staged extension");
        Ok(result)
    };
    let saved = install("A")?;
    assert_eq!(fs::read_to_string(saved.join("scripts/A"))?, "A");
    assert_eq!(install("B")?, saved);
    assert_eq!(fs::read_to_string(saved.join("manifest.json"))?, "B");
    assert_eq!(fs::read_to_string(saved.join("scripts/B"))?, "B");
    assert!(!saved.join("scripts/A").exists());
    Ok(())
}
