//! Tauri shell: thin adapters from IPC commands to core crates (`docs/tech/architecture.md`).
//! Same crate on iOS/Android (`docs/tech/mobile.md`): desktop-only features compile there but
//! are never started.
#![cfg_attr(
    mobile,
    expect(dead_code, reason = "desktop-only features are not started on mobile")
)]

#[cfg(all(feature = "e2e", not(debug_assertions)))]
compile_error!("feature `e2e` auto-unlocks and auto-approves pairing; debug builds only");

mod agents;
mod autolock;
#[cfg(any(mobile, test))]
mod background;
mod biometric;
mod bridge;
#[cfg(desktop)]
mod clipboard;
mod commands;
#[cfg(feature = "e2e")]
mod e2e;
mod error;
mod favicons;
mod item_view;
#[cfg(mobile)]
mod mobile;
#[cfg(all(desktop, test))]
mod mobile {
    pub(crate) mod locked;
}
#[cfg(mobile)]
use mobile::clipboard;
// Links the UniFFI exports into this cdylib: the Kotlin autofill providers load them from
// `librs_pass_desktop.so` (docs/tech/mobile.md § Autofill providers).
#[cfg(target_os = "android")]
use rs_pass_ffi as _;
mod native_dialog;
mod native_hosts;
mod native_text;
mod p2p;
mod pairing;
mod prefs;
#[cfg(desktop)]
mod quick;
mod registry;
#[cfg_attr(mobile, path = "ssh_agent/unsupported.rs")]
mod ssh_agent;
mod state;
mod sync;

use std::path::PathBuf;

use tauri::Manager;

use crate::registry::specta_builder;
use crate::state::Session;

fn data_dir() -> PathBuf {
    rs_pass_vault::default_data_dir().unwrap_or_else(|| PathBuf::from("."))
}

/// Vault file shared with the CLI, incl. its `RS_PASS_VAULT` override (`apps/cli`).
#[cfg(desktop)]
fn vault_path(data: &std::path::Path) -> PathBuf {
    std::env::var_os("RS_PASS_VAULT")
        .map(PathBuf::from)
        .or_else(rs_pass_vault::default_path)
        .unwrap_or_else(|| data.join("vault.rspass"))
}

#[cfg(desktop)]
#[expect(
    clippy::unnecessary_wraps,
    reason = "same signature as the mobile variant"
)]
fn app_data(_: &tauri::AppHandle) -> tauri::Result<PathBuf> {
    Ok(data_dir())
}

#[cfg(mobile)]
fn app_data(app: &tauri::AppHandle) -> tauri::Result<PathBuf> {
    mobile::data_dir(app)
}

#[cfg(desktop)]
fn session(_: &tauri::AppHandle, data: &std::path::Path) -> Session {
    Session::new(
        vault_path(data),
        data.to_path_buf(),
        data.join("keys"),
        data.join("desktop.json"),
        biometric::platform_store(data),
    )
}

#[cfg(mobile)]
fn session(app: &tauri::AppHandle, data: &std::path::Path) -> Session {
    let session = Session::new(
        data.join("vault.rspass"),
        data.to_path_buf(),
        data.join("keys"),
        data.join("desktop.json"),
        mobile::biometric_store(app),
    );
    #[cfg(target_os = "ios")]
    let session = {
        use rs_pass_tauri_plugin::MobileExt as _;
        let mut session = session;
        let plugin = app.rs_pass();
        session.clear_native_pending = Some(Box::new(move || {
            plugin.pending_clear().map_err(|e| error::internal(&e))
        }));
        session
    };
    session
}

#[cfg(desktop)]
fn platform_plugins(app: tauri::Builder<tauri::Wry>) -> tauri::Builder<tauri::Wry> {
    // E2E runs next to an installed app; single-instance would hand off to it. The plugin's
    // lock is per app id, not per data dir: a second profile (`RS_PASS_DATA_DIR`) runs on its
    // own instead of focusing the first one.
    // A file dropped on the main window opens the import (`commands/transfer.rs`).
    // Closing the main window quits, also while the hidden Quick Access window exists.
    let app = app
        .plugin(quick::plugin())
        // Tray icon position for the macOS menu bar panel (`quick.rs`); Rust calls only.
        .plugin(tauri_plugin_positioner::init())
        .on_window_event(|window, event| match event {
            tauri::WindowEvent::DragDrop(tauri::DragDropEvent::Drop { paths, .. })
                if window.label() == "main" =>
            {
                commands::transfer::on_file_drop(window.app_handle(), paths);
            }
            tauri::WindowEvent::Destroyed if window.label() == "main" => {
                window.app_handle().exit(0);
            }
            _ => {}
        });
    if cfg!(feature = "e2e") || std::env::var_os("RS_PASS_DATA_DIR").is_some() {
        return app;
    }
    app.plugin(tauri_plugin_single_instance::init(|app, _, _| {
        quick::show_main(app);
    }))
}

#[cfg(mobile)]
fn platform_plugins(app: tauri::Builder<tauri::Wry>) -> tauri::Builder<tauri::Wry> {
    use tauri::webview::{PermissionKind, PermissionResponse};

    // reqwest is built with `rustls-no-provider` (`Cargo.toml`); clients that do not pass a
    // provider (Tauri's mobile dev-server proxy) use this one. Err = already installed.
    let _ = rustls::crypto::ring::default_provider().install_default();
    app.plugin(rs_pass_tauri_plugin::init())
        .manage(mobile::Background::default())
        // Camera access is reserved for the native pairing scanner.
        .on_permission_request(|_, kind| match kind {
            PermissionKind::Camera => PermissionResponse::Deny,
            _ => PermissionResponse::Default,
        })
        .on_window_event(mobile::on_window_event)
}

/// Window background until the web view paints: no white flash in dark mode.
#[cfg(desktop)]
fn match_system_theme(window: &tauri::WebviewWindow) {
    let dark = window.theme().is_ok_and(|t| t == tauri::Theme::Dark);
    let color = if dark {
        tauri::window::Color(10, 10, 10, 255)
    } else {
        tauri::window::Color(255, 255, 255, 255)
    };
    let _ = window.set_background_color(Some(color));
}

/// `<data dir>/logs/rs-pass-app.<date>.log`, else stderr (`docs/tech/diagnostics.md`). First
/// in `setup`: later failures are logged.
fn logs(app: &tauri::AppHandle) -> tauri::Result<PathBuf> {
    use rs_pass_diagnostics::{Cause, Step, logs};

    let unavailable = |reason| {
        let _ = error::CommandError::with_cause(
            error::ErrorCode::Internal,
            Cause::named("LOG", reason),
        )
        .at(Step::Settings);
    };
    let data = app_data(app).inspect_err(|_| {
        logs::init_stderr();
        unavailable("DATADIR");
    })?;
    if logs::init_files(&logs::dir(&data), "rs-pass-app").is_err() {
        unavailable("FILE");
    }
    tracing::info!(version = env!("CARGO_PKG_VERSION"), "started");
    Ok(data)
}

/// # Panics
/// If the Tauri runtime fails to start (no system web view, invalid config).
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let builder = specta_builder();
    platform_plugins(tauri::Builder::default())
        .plugin(tauri_plugin_dialog::init())
        // Rust calls only (`commands::items::open`): no link-click script, no JS permission.
        .plugin(
            tauri_plugin_opener::Builder::new()
                .open_js_links_on_click(false)
                .build(),
        )
        .manage(bridge::Connections::default())
        .invoke_handler(builder.invoke_handler())
        .setup(move |app| {
            let data = logs(app.handle())?;
            app.manage(session(app.handle(), &data));
            builder.mount_events(app);
            autolock::spawn_watcher(app.handle().clone());
            sync::spawn_worker(app.handle().clone());
            #[cfg(desktop)]
            {
                if let Some(window) = app.get_webview_window("main") {
                    match_system_theme(&window);
                }
                quick::setup(app.handle());
                bridge::spawn(app.handle().clone(), data.clone());
                ssh_agent::setup(app.handle(), &data);
            }
            #[cfg(mobile)]
            mobile::setup(app.handle(), &data);
            #[cfg(feature = "e2e")]
            e2e::unlock_from_env(app.handle());
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("Tauri runtime failed to start")
        .run(on_run_event);
}

/// `otpauth://` links ("Set Up Codes In", `docs/tech/mobile.md` § Verification code setup).
#[cfg(target_os = "ios")]
fn on_run_event(app: &tauri::AppHandle, event: tauri::RunEvent) {
    if let tauri::RunEvent::Opened { urls } = event {
        commands::totp::setup::receive(app, &urls);
        mobile::widget::opened(app, &urls);
    }
}

#[cfg(not(target_os = "ios"))]
fn on_run_event(_: &tauri::AppHandle, _: tauri::RunEvent) {}
