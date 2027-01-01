//! Native messaging host manifests (`docs/tech/browser-extension.md` § Host manifests).
//! macOS, Linux: per-browser manifest files and the shared Mozilla location.
//! Windows: one manifest file per family in the app data dir, referenced from HKCU registry keys.

#[cfg(windows)]
mod registry;

use std::io;
use std::path::{Path, PathBuf};

use crate::{CHROME_EXTENSION_ID, FIREFOX_EXTENSION_ID, HOST_NAME};

/// File name of the native host binary, shipped next to the desktop executable.
pub const HOST_BINARY: &str = if cfg!(windows) {
    "rs-pass-native-host.exe"
} else {
    "rs-pass-native-host"
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserFamily {
    /// Chrome, Chromium, Brave, Edge.
    Chromium,
    Firefox,
}

impl BrowserFamily {
    #[cfg(windows)]
    fn name(self) -> &'static str {
        match self {
            Self::Chromium => "chromium",
            Self::Firefox => "firefox",
        }
    }
}

/// Host manifests of the current user.
#[derive(Debug, Clone)]
pub struct HostManifests {
    #[cfg_attr(
        windows,
        expect(dead_code, reason = "registry keys instead of profile folders")
    )]
    home: PathBuf,
    #[cfg_attr(
        not(windows),
        expect(dead_code, reason = "Windows manifest files only")
    )]
    data_dir: PathBuf,
}

impl HostManifests {
    /// `home`: user home (macOS, Linux). `data_dir`: app data dir (Windows manifest files).
    #[must_use]
    pub fn new(home: PathBuf, data_dir: PathBuf) -> Self {
        Self { home, data_dir }
    }

    /// Manifests can be installed on this OS at all.
    #[must_use]
    pub const fn supported() -> bool {
        cfg!(any(target_os = "macos", target_os = "linux", windows))
    }

    /// Registers `host` for `family`; returns how many registrations were written.
    ///
    /// # Errors
    /// I/O or registry errors.
    pub fn install(&self, family: BrowserFamily, host: &Path) -> io::Result<usize> {
        let json = serde_json::to_vec_pretty(&manifest(family, host))?;
        #[cfg(windows)]
        {
            let path = self.windows_manifest(family);
            write_file(&path, &json)?;
            registry::register(family, &path)
        }
        #[cfg(not(windows))]
        {
            let mut count = 0;
            for path in self.manifest_paths(family) {
                write_file(&path, &json)?;
                count += 1;
            }
            Ok(count)
        }
    }

    /// # Errors
    /// I/O or registry errors other than "not found".
    pub fn uninstall(&self, family: BrowserFamily) -> io::Result<()> {
        #[cfg(windows)]
        {
            registry::unregister(family)?;
            remove_file(&self.windows_manifest(family))
        }
        #[cfg(not(windows))]
        self.manifest_paths(family)
            .try_for_each(|path| remove_file(&path))
    }

    #[must_use]
    pub fn installed(&self, family: BrowserFamily) -> bool {
        #[cfg(windows)]
        {
            registry::registered(family, &self.windows_manifest(family))
        }
        #[cfg(not(windows))]
        self.manifest_paths(family).any(|p| p.is_file())
    }

    #[cfg(windows)]
    fn windows_manifest(&self, family: BrowserFamily) -> PathBuf {
        self.data_dir
            .join("native-hosts")
            .join(format!("{}.json", family.name()))
    }

    #[cfg(not(windows))]
    fn manifest_paths(&self, family: BrowserFamily) -> impl Iterator<Item = PathBuf> + '_ {
        unix_locations(family)
            .iter()
            .filter_map(move |(root, dir)| {
                let root = self.home.join(root);
                root.is_dir()
                    .then(|| root.join(dir).join(format!("{HOST_NAME}.json")))
            })
    }
}

fn manifest(family: BrowserFamily, host: &Path) -> serde_json::Value {
    let mut value = serde_json::json!({
        "name": HOST_NAME,
        "description": "rs-pass desktop bridge",
        "path": host,
        "type": "stdio",
    });
    let (key, allowed) = match family {
        BrowserFamily::Chromium => (
            "allowed_origins",
            format!("chrome-extension://{CHROME_EXTENSION_ID}/"),
        ),
        BrowserFamily::Firefox => ("allowed_extensions", FIREFOX_EXTENSION_ID.to_owned()),
    };
    value[key] = serde_json::json!([allowed]);
    value
}

fn write_file(path: &Path, contents: &[u8]) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(path, contents)
}

fn remove_file(path: &Path) -> io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

#[cfg(not(windows))]
const MACOS_CHROMIUM: &[(&str, &str)] = &[
    (
        "Library/Application Support/Google/Chrome",
        "NativeMessagingHosts",
    ),
    (
        "Library/Application Support/Google/Chrome Beta",
        "NativeMessagingHosts",
    ),
    (
        "Library/Application Support/Google/Chrome Dev",
        "NativeMessagingHosts",
    ),
    (
        "Library/Application Support/Google/Chrome Canary",
        "NativeMessagingHosts",
    ),
    (
        "Library/Application Support/Chromium",
        "NativeMessagingHosts",
    ),
    (
        "Library/Application Support/BraveSoftware/Brave-Browser",
        "NativeMessagingHosts",
    ),
    (
        "Library/Application Support/BraveSoftware/Brave-Browser-Beta",
        "NativeMessagingHosts",
    ),
    (
        "Library/Application Support/BraveSoftware/Brave-Browser-Nightly",
        "NativeMessagingHosts",
    ),
    (
        "Library/Application Support/Microsoft Edge",
        "NativeMessagingHosts",
    ),
    (
        "Library/Application Support/Microsoft Edge Beta",
        "NativeMessagingHosts",
    ),
    (
        "Library/Application Support/Microsoft Edge Dev",
        "NativeMessagingHosts",
    ),
    (
        "Library/Application Support/Microsoft Edge Canary",
        "NativeMessagingHosts",
    ),
    (
        "Library/Application Support/Arc/User Data",
        "NativeMessagingHosts",
    ),
    (
        "Library/Application Support/Stedding",
        "NativeMessagingHosts",
    ),
    (
        "Library/Application Support/Vivaldi",
        "NativeMessagingHosts",
    ),
    (
        "Library/Application Support/Yandex/YandexBrowser",
        "NativeMessagingHosts",
    ),
];

/// `(profile root, manifest dir)` relative to the home directory. An empty root
/// registers the shared Mozilla location even when no Firefox profile exists.
#[cfg(not(windows))]
fn unix_locations(family: BrowserFamily) -> &'static [(&'static str, &'static str)] {
    match family {
        BrowserFamily::Chromium if cfg!(target_os = "macos") => MACOS_CHROMIUM,
        BrowserFamily::Firefox if cfg!(target_os = "macos") => &[
            (
                "",
                "Library/Application Support/Mozilla/NativeMessagingHosts",
            ),
            (
                "Library/Application Support/LibreWolf",
                "NativeMessagingHosts",
            ),
        ],
        BrowserFamily::Chromium if cfg!(target_os = "linux") => &[
            (".config/google-chrome", "NativeMessagingHosts"),
            (".config/google-chrome-beta", "NativeMessagingHosts"),
            (".config/google-chrome-unstable", "NativeMessagingHosts"),
            (".config/chromium", "NativeMessagingHosts"),
            (
                ".config/BraveSoftware/Brave-Browser",
                "NativeMessagingHosts",
            ),
            (
                ".config/BraveSoftware/Brave-Browser-Beta",
                "NativeMessagingHosts",
            ),
            (
                ".config/BraveSoftware/Brave-Browser-Nightly",
                "NativeMessagingHosts",
            ),
            (".config/microsoft-edge", "NativeMessagingHosts"),
            (".config/microsoft-edge-beta", "NativeMessagingHosts"),
            (".config/microsoft-edge-dev", "NativeMessagingHosts"),
            (".config/vivaldi", "NativeMessagingHosts"),
            (".config/vivaldi-snapshot", "NativeMessagingHosts"),
            (".config/yandex-browser", "NativeMessagingHosts"),
            (".config/yandex-browser-beta", "NativeMessagingHosts"),
        ],
        BrowserFamily::Firefox if cfg!(target_os = "linux") => &[
            ("", ".mozilla/native-messaging-hosts"),
            (".librewolf", "native-messaging-hosts"),
        ],
        _ => &[],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_allows_only_the_family_extension() {
        let host = Path::new("/opt/rs-pass/rs-pass-native-host");
        let chromium = manifest(BrowserFamily::Chromium, host);
        assert_eq!(chromium["name"], HOST_NAME);
        assert_eq!(chromium["path"], "/opt/rs-pass/rs-pass-native-host");
        assert_eq!(
            chromium["allowed_origins"],
            serde_json::json!([format!("chrome-extension://{CHROME_EXTENSION_ID}/")])
        );
        assert!(chromium.get("allowed_extensions").is_none());
        let firefox = manifest(BrowserFamily::Firefox, host);
        assert_eq!(
            firefox["allowed_extensions"],
            serde_json::json!([FIREFOX_EXTENSION_ID])
        );
        assert!(firefox.get("allowed_origins").is_none());
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn writes_only_for_present_chromium_browsers_and_removes_again() -> io::Result<()> {
        let home = tempfile::tempdir()?;
        let (chrome_root, _) = unix_locations(BrowserFamily::Chromium)[0];
        std::fs::create_dir_all(home.path().join(chrome_root))?;
        let manifests = HostManifests::new(home.path().to_owned(), home.path().join("data"));
        let host = Path::new("/opt/rs-pass/rs-pass-native-host");

        assert_eq!(manifests.install(BrowserFamily::Chromium, host)?, 1);
        assert!(manifests.installed(BrowserFamily::Chromium));

        manifests.uninstall(BrowserFamily::Chromium)?;
        assert!(!manifests.installed(BrowserFamily::Chromium));
        Ok(())
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn registers_firefox_family_on_a_librewolf_only_installation() -> io::Result<()> {
        let home = tempfile::tempdir()?;
        let (shared, librewolf) = if cfg!(target_os = "macos") {
            (
                "Library/Application Support/Mozilla",
                "Library/Application Support/LibreWolf",
            )
        } else {
            (".mozilla", ".librewolf")
        };
        let host_dir = if cfg!(target_os = "macos") {
            "NativeMessagingHosts"
        } else {
            "native-messaging-hosts"
        };
        let path = |root| {
            home.path()
                .join(root)
                .join(host_dir)
                .join(format!("{HOST_NAME}.json"))
        };
        let manifests = HostManifests::new(home.path().to_owned(), home.path().join("data"));
        let host = Path::new("/opt/rs-pass/rs-pass-native-host");
        let family = BrowserFamily::Firefox;

        assert_eq!(manifests.install(family, host)?, 1);
        assert!(path(shared).is_file());
        assert!(!home.path().join(librewolf).exists());
        manifests.uninstall(family)?;
        std::fs::remove_dir_all(home.path().join(shared))?;

        std::fs::create_dir_all(home.path().join(librewolf))?;
        assert_eq!(manifests.install(family, host)?, 2);
        for path in [path(shared), path(librewolf)] {
            let installed: serde_json::Value = serde_json::from_slice(&std::fs::read(path)?)?;
            assert_eq!(installed, manifest(family, host));
        }
        assert!(manifests.installed(family));
        manifests.uninstall(family)?;
        assert!(!path(shared).exists());
        assert!(!path(librewolf).exists());
        assert!(!manifests.installed(family));
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn registers_and_removes_stedding_host() -> io::Result<()> {
        let home = tempfile::tempdir()?;
        let root = home.path().join("Library/Application Support/Stedding");
        let path = root
            .join("NativeMessagingHosts")
            .join(format!("{HOST_NAME}.json"));
        let manifests = HostManifests::new(home.path().to_owned(), home.path().join("data"));
        let host = Path::new("/Applications/rs-pass.app/Contents/MacOS/rs-pass-native-host");

        assert_eq!(manifests.install(BrowserFamily::Chromium, host)?, 0);
        std::fs::create_dir_all(&root)?;
        assert_eq!(manifests.install(BrowserFamily::Chromium, host)?, 1);
        let installed: serde_json::Value = serde_json::from_slice(&std::fs::read(&path)?)?;
        assert_eq!(installed, manifest(BrowserFamily::Chromium, host));
        manifests.uninstall(BrowserFamily::Chromium)?;
        assert!(!path.exists());
        Ok(())
    }
}
