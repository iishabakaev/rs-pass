//! Native messaging host manifests ([`rs_pass_bridge::HostManifests`]) and the bundled host
//! binary (`docs/tech/browser-extension.md` § Host manifests).

use std::io;
use std::path::{Path, PathBuf};

use rs_pass_bridge::{HOST_BINARY, HostManifests};
use serde::{Deserialize, Serialize};
use specta::Type;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum BrowserFamily {
    /// Chrome, Chromium, Brave, Edge, Vivaldi, Yandex Browser, Arc.
    Chromium,
    Firefox,
}

impl From<BrowserFamily> for rs_pass_bridge::BrowserFamily {
    fn from(family: BrowserFamily) -> Self {
        match family {
            BrowserFamily::Chromium => Self::Chromium,
            BrowserFamily::Firefox => Self::Firefox,
        }
    }
}

fn manifests(home: &Path) -> HostManifests {
    HostManifests::new(home.to_owned(), crate::data_dir())
}

/// Supported on this OS at all.
pub const fn supported() -> bool {
    HostManifests::supported()
}

/// Registers the host with every browser of `family`; returns how many.
///
/// # Errors
/// I/O or registry errors.
pub fn install(home: &Path, family: BrowserFamily, host: &Path) -> io::Result<usize> {
    let host = stable_host(host)?;
    manifests(home).install(family.into(), &host)
}

/// # Errors
/// I/O or registry errors other than "not found".
pub fn uninstall(home: &Path, family: BrowserFamily) -> io::Result<()> {
    manifests(home).uninstall(family.into())
}

pub fn installed(home: &Path, family: BrowserFamily) -> bool {
    manifests(home).installed(family.into())
}

/// Host binary next to the desktop executable (bundle `externalBin`; `cargo build` in dev).
pub fn host_binary() -> Option<PathBuf> {
    let path = std::env::current_exe().ok()?.parent()?.join(HOST_BINARY);
    path.is_file().then_some(path)
}

/// An `AppImage` runs from a temporary mount, so browsers get a copy in the data dir instead,
/// refreshed on every install.
fn stable_host(host: &Path) -> io::Result<PathBuf> {
    if !cfg!(target_os = "linux") || std::env::var_os("APPIMAGE").is_none() {
        return Ok(host.to_owned());
    }
    let dir = crate::data_dir().join("native-host");
    std::fs::create_dir_all(&dir)?;
    let dest = dir.join(HOST_BINARY);
    // Rename over the old copy: overwriting a running executable fails with ETXTBSY.
    let tmp = dir.join(format!("{HOST_BINARY}.new"));
    std::fs::copy(host, &tmp)?;
    std::fs::rename(&tmp, &dest)?;
    Ok(dest)
}
