use std::sync::atomic::{AtomicBool, Ordering};

use rs_pass_tauri_plugin::MobileExt as _;
use tauri::{AppHandle, ipc::Channel};
use tauri_specta::Event as _;

use crate::commands::generator::widget::GeneratorWidgetRequested;

static PENDING: AtomicBool = AtomicBool::new(false);

pub(crate) fn listen(app: &AppHandle) {
    let handle = app.clone();
    let plugin = app.rs_pass();
    tauri::async_runtime::spawn(async move {
        let channel = Channel::new(move |_| {
            request(&handle);
            Ok(())
        });
        if plugin.widget_shortcut_listen(channel).await.is_err() {
            tracing::warn!("widget shortcut listener unavailable");
        }
    });
}

#[cfg(target_os = "ios")]
pub(crate) fn opened(app: &AppHandle, urls: &[tauri::Url]) {
    if urls
        .iter()
        .any(|url| matches!(url.as_str(), "rs-pass://generator" | "rs-pass://generator/"))
    {
        request(app);
    }
}

fn request(app: &AppHandle) {
    PENDING.store(true, Ordering::Relaxed);
    let _ = GeneratorWidgetRequested.emit(app);
}

pub(crate) fn take() -> bool {
    PENDING.swap(false, Ordering::Relaxed)
}
