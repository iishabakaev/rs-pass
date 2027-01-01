//! Quick Access (`docs/product/desktop.md` § Quick Access): a global shortcut toggles a small
//! always-on-top search window (`/quick`); a tray icon offers Quick Access, Lock and Quit.
//! macOS: a left click on the menu bar icon toggles the same window as a panel under the icon,
//! the menu opens on a right click. Closing the main window still quits the app.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{
    AppHandle, LogicalSize, Manager, WebviewUrl, WebviewWindow, WebviewWindowBuilder, Wry,
};
use tauri_plugin_global_shortcut::{GlobalShortcutExt, Shortcut, ShortcutState};
use tauri_specta::Event as _;

use crate::commands::items::quick::{ItemUse, QuickHidden, QuickShown};
use crate::error::{CommandResult, ErrorCode};
use crate::state::Session;

#[cfg(target_os = "macos")]
mod panel;

#[derive(Default)]
struct Presented(AtomicBool);

pub(crate) fn is_presented(app: &AppHandle) -> bool {
    app.state::<Presented>().0.load(Ordering::Acquire)
}

pub const LABEL: &str = "quick";
/// Not `CmdOrCtrl+Shift+Space`: macOS 27 opens Siri on it (system shortcut, also with Siri's
/// own shortcut off), which takes the focus from the window.
pub const DEFAULT_SHORTCUT: &str = "CmdOrCtrl+Shift+Backslash";

/// Plugin whose handler toggles the window on any registered shortcut (only ours).
pub fn plugin() -> tauri::plugin::TauriPlugin<Wry> {
    tauri_plugin_global_shortcut::Builder::new()
        .with_handler(|app, _, event| {
            if event.state() == ShortcutState::Pressed {
                toggle(app);
            }
        })
        .build()
}

/// Tray and the stored shortcut. A taken shortcut leaves Quick Access on the tray only.
/// No tray (Linux without `libayatana-appindicator3`): shortcut only.
pub fn setup(app: &AppHandle) {
    app.manage(FocusLost::default());
    app.manage(Presented::default());
    // Wry activates the application when constructing a webview. Create it while launching
    // so the first global shortcut never brings the main app to the foreground.
    #[cfg(target_os = "macos")]
    if create(app).is_err() {
        unavailable("WINDOW");
    }
    if tray(app).is_err() {
        unavailable("TRAY");
    }
    if let Some(shortcut) = stored(&app.state::<Session>())
        && app.global_shortcut().register(shortcut).is_err()
    {
        unavailable("SHORTCUT");
    }
}

fn unavailable(stage: &'static str) {
    let _ = crate::error::CommandError::with_cause(
        crate::error::ErrorCode::Internal,
        rs_pass_diagnostics::Cause::named("QUICK", stage),
    )
    .at(rs_pass_diagnostics::Step::Settings);
}

/// Shortcut text of the device prefs; `None` when turned off or unparsable.
pub fn stored(s: &Session) -> Option<Shortcut> {
    let text = s.prefs.get().quick_shortcut;
    let text = text.as_deref().unwrap_or(DEFAULT_SHORTCUT);
    if text.is_empty() {
        return None;
    }
    text.parse().ok()
}

/// Replaces the registered shortcut with `next` (`None` = off). On failure the old one stays.
pub fn replace(app: &AppHandle, next: Option<Shortcut>) -> CommandResult<()> {
    let shortcuts = app.global_shortcut();
    let old = stored(&app.state::<Session>());
    if old == next {
        return Ok(());
    }
    if let Some(old) = old {
        let _ = shortcuts.unregister(old);
    }
    if let Some(next) = next
        && shortcuts.register(next).is_err()
    {
        if let Some(old) = old {
            let _ = shortcuts.register(old);
        }
        return Err(ErrorCode::ShortcutUnavailable.into());
    }
    Ok(())
}

/// Tray menu entries, relabeled when the UI reports its language.
struct TrayMenu([(MenuItem<Wry>, &'static str, &'static str); 4]);

const TRAY_ITEMS: [(&str, &str, &str); 4] = [
    ("quick", "Quick Access", "Быстрый доступ"),
    ("open", "Open rs-pass", "Открыть rs-pass"),
    ("lock", "Lock", "Заблокировать"),
    ("quit", "Quit rs-pass", "Выйти из rs-pass"),
];

/// Tray texts in the UI language (`app_set_locale`).
pub fn relabel(app: &AppHandle) {
    if let Some(menu) = app.try_state::<TrayMenu>() {
        for (item, en, ru) in &menu.0 {
            let _ = item.set_text(crate::native_text::tr(en, ru));
        }
    }
}

fn tray(app: &AppHandle) -> tauri::Result<()> {
    let [quick, open, lock, quit] = TRAY_ITEMS.map(|(id, en, ru)| {
        MenuItem::with_id(app, id, crate::native_text::tr(en, ru), true, None::<&str>)
            .map(|item| (item, en, ru))
    });
    let items = [quick?, open?, lock?, quit?];
    let separator = PredefinedMenuItem::separator(app)?;
    let menu = Menu::with_items(
        app,
        &[
            &items[0].0,
            &items[1].0,
            &items[2].0,
            &separator,
            &items[3].0,
        ],
    )?;
    app.manage(TrayMenu(items));
    let mut tray = TrayIconBuilder::with_id("main")
        .tooltip("rs-pass")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "quick" => show(app),
            "open" => show_main(app),
            "lock" => {
                hide(app);
                crate::autolock::lock(app);
            }
            "quit" => app.exit(0),
            _ => {}
        })
        // Left click: macOS the panel under the icon, Windows the main window; the menu opens
        // on a right click. Linux sends no tray clicks (menu only).
        .on_tray_icon_event(|tray, event| {
            let app = tray.app_handle();
            tauri_plugin_positioner::on_tray_event(app, &event);
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                if cfg!(target_os = "macos") {
                    toggle_panel(app);
                } else {
                    show_main(app);
                }
            }
        });
    // macOS menu bar: monochrome template the system tints; elsewhere the colour app icon.
    if cfg!(target_os = "macos") {
        tray = tray
            .icon(tauri::include_image!("icons/tray.png"))
            .icon_as_template(true);
    } else if let Some(icon) = app.default_window_icon() {
        tray = tray.icon(icon.clone());
    }
    tray.build(app)?;
    Ok(())
}

/// Shows the main window; Quick Access goes away (and the main window refetches).
pub fn show_main(app: &AppHandle) {
    hide(app);
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

fn toggle(app: &AppHandle) {
    #[cfg(target_os = "macos")]
    let active = is_presented(app);
    #[cfg(not(target_os = "macos"))]
    let active = app
        .get_webview_window(LABEL)
        .is_some_and(|w| w.is_visible().unwrap_or(false) && w.is_focused().unwrap_or(false));
    if active {
        hide(app);
    } else {
        show(app);
    }
}

/// Menu bar icon click: the panel under the icon, or away when it is shown.
fn toggle_panel(app: &AppHandle) {
    if is_presented(app) {
        hide(app);
    } else if !app.state::<FocusLost>().within(Duration::from_millis(400)) {
        // Pressing the icon can hide the panel before the tray click arrives.
        show_at(app, Place::UnderTrayIcon);
    }
}

/// When the window last hid because it lost the focus.
#[derive(Default)]
struct FocusLost(Mutex<Option<Instant>>);

impl FocusLost {
    fn now(&self) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(Instant::now());
    }

    fn within(&self, span: Duration) -> bool {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some_and(|at| at.elapsed() < span)
    }
}

/// Where the window appears: centred with the shortcut and the tray menu, under the menu bar
/// icon after a click on it (macOS).
#[derive(Clone, Copy)]
enum Place {
    Center,
    UnderTrayIcon,
}

/// Centred window; the panel under the menu bar icon is taller and narrower (list and details
/// in one column, like the menu bar items of macOS).
const WINDOW_SIZE: LogicalSize<f64> = LogicalSize::new(640.0, 420.0);
const PANEL_SIZE: LogicalSize<f64> = LogicalSize::new(380.0, 520.0);

/// Shows (creating on first use) and focuses the window, centred; the UI clears and focuses
/// its search.
pub fn show(app: &AppHandle) {
    show_at(app, Place::Center);
}

fn show_at(app: &AppHandle, place: Place) {
    use tauri_plugin_positioner::{Position, WindowExt as _};

    let window = match app.get_webview_window(LABEL) {
        Some(w) => w,
        None => match create(app) {
            Ok(w) => w,
            Err(_) => return unavailable("WINDOW"),
        },
    };
    match place {
        Place::Center => {
            let _ = window.set_size(WINDOW_SIZE);
            let _ = window.center();
        }
        Place::UnderTrayIcon => {
            let _ = window.set_size(PANEL_SIZE);
            // Kept on the icon's screen; no known icon position yet: centred.
            if window
                .move_window_constrained(Position::TrayBottomCenter)
                .is_err()
            {
                let _ = window.center();
            }
        }
    }
    #[cfg(target_os = "macos")]
    if panel::present(&window, matches!(place, Place::Center)).is_err() {
        unavailable("PRESENT");
    }
    #[cfg(not(target_os = "macos"))]
    if window.show().is_ok() {
        let _ = window.set_focus();
        shown(app);
    } else {
        unavailable("PRESENT");
    }
}

fn shown(app: &AppHandle) {
    app.state::<Presented>().0.store(true, Ordering::Release);
    let _ = QuickShown.emit_to(app, LABEL);
}

/// Hide the panel and refresh "Recently used" in the main window.
pub fn hide(app: &AppHandle) {
    #[cfg(target_os = "macos")]
    {
        let handle = app.clone();
        let _ = app.run_on_main_thread(move || conceal(&handle));
    }
    #[cfg(not(target_os = "macos"))]
    conceal(app);
}

fn conceal(app: &AppHandle) {
    #[cfg(target_os = "macos")]
    panel::dismiss();
    #[cfg(not(target_os = "macos"))]
    if let Some(window) = app.get_webview_window(LABEL) {
        let _ = window.hide();
    }
    if app.state::<Presented>().0.swap(false, Ordering::AcqRel) {
        let _ = QuickHidden { used: Vec::new() }.emit_to(app, LABEL);
    }
    match last_uses(&app.state::<Session>()) {
        Ok(used) => {
            let _ = QuickHidden { used }.emit_to(app, "main");
        }
        Err(e) if e.code == ErrorCode::Locked => {}
        Err(e) => tracing::warn!("last uses not sent ({:?})", e.code),
    }
}

/// This device's last use per item, all vaults of the account.
fn last_uses(s: &Session) -> CommandResult<Vec<ItemUse>> {
    s.with_account(|a| {
        let mut out = Vec::new();
        for v in a.vaults() {
            out.extend(v.last_used()?.into_iter().map(|(id, at)| ItemUse {
                id: crate::commands::items::qualified(v.id(), id),
                at: at.0,
            }));
        }
        Ok(out)
    })
}

fn create(app: &AppHandle) -> tauri::Result<WebviewWindow> {
    let window = WebviewWindowBuilder::new(app, LABEL, WebviewUrl::App("quick".into()))
        .title("rs-pass Quick Access")
        .inner_size(WINDOW_SIZE.width, WINDOW_SIZE.height)
        .resizable(false)
        .decorations(false)
        .always_on_top(true)
        .skip_taskbar(true)
        .visible(false);
    let window = window.build()?;
    crate::match_system_theme(&window);
    let handle = app.clone();
    window.on_window_event(move |event| match event {
        tauri::WindowEvent::CloseRequested { api, .. } => {
            api.prevent_close();
            hide(&handle);
        }
        // Another app or window took focus. Not while locked: the Touch ID prompt takes it.
        tauri::WindowEvent::Focused(false) if handle.state::<Session>().is_unlocked() => {
            handle.state::<FocusLost>().now();
            hide(&handle);
        }
        _ => {}
    });
    Ok(window)
}

#[cfg(test)]
mod tests {
    use tauri_plugin_global_shortcut::Shortcut;

    #[test]
    fn default_shortcut_parses() {
        assert!(super::DEFAULT_SHORTCUT.parse::<Shortcut>().is_ok());
    }

    #[test]
    fn last_uses_of_every_vault_once_unlocked() -> crate::error::CommandResult<()> {
        use crate::commands::tests::{PASSWORD, login, session};
        use crate::commands::{items, vault};
        use crate::error::ErrorCode;

        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        let locked = super::last_uses(&s).map(|_| ()).map_err(|e| e.code);
        assert_eq!(locked, Err(ErrorCode::Locked));
        vault::create(&s, &secrecy::SecretString::from(PASSWORD))?;
        let id = items::create(&s, &login(None))?;
        items::create(&s, &login(None))?;
        assert!(super::last_uses(&s)?.is_empty());
        items::mark_used(&s, crate::item_view::parse_id(&id)?);
        let used = super::last_uses(&s)?;
        assert_eq!(used.len(), 1);
        assert_eq!(
            used[0].id,
            format!("{}:{id}", crate::commands::tests::personal(&s))
        );
        assert!(used[0].at > 0);
        Ok(())
    }
}
