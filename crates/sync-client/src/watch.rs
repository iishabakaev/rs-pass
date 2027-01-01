//! Change notifications for other devices' logs and activity files (`notify`).

use notify::{EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use rs_pass_model::DeviceId;

use crate::{FolderTransport, Result};

/// Keeps the OS watcher alive; drop to stop.
#[derive(Debug)]
pub struct FolderWatch {
    _watcher: RecommendedWatcher,
}

impl FolderWatch {
    /// Call `on_change` with the device whose history changed. Notifications are hints: callers still
    /// `pull` with cursors, and should also poll (sync tools may update files without events).
    ///
    /// # Errors
    /// [`crate::Error::Watch`] if the OS watcher cannot start.
    pub fn start(
        transport: &FolderTransport,
        on_change: impl Fn(DeviceId) + Send + 'static,
    ) -> Result<Self> {
        let mut watcher =
            notify::recommended_watcher(move |event: notify::Result<notify::Event>| {
                let Ok(event) = event else { return };
                if matches!(event.kind, EventKind::Access(_)) {
                    return;
                }
                let devices = event.paths.iter().filter_map(|p| {
                    let file = p.file_name()?.to_str()?;
                    file.strip_suffix(".log")
                        .or_else(|| file.strip_suffix(".activity"))?
                        .parse::<DeviceId>()
                        .ok()
                });
                for device in devices {
                    on_change(device);
                }
            })?;
        watcher.watch(&transport.devices_dir(), RecursiveMode::NonRecursive)?;
        Ok(Self { _watcher: watcher })
    }
}
