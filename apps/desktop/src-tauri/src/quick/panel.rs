//! The hidden Tauri window owns the Quick Access webview. `AppKit` presents that same view in
//! a nonactivating panel so typing into it does not switch apps or leave a full-screen Space.
#![expect(
    unsafe_code,
    reason = "typed AppKit subclass and scoped Tauri native handles"
)]

mod window;

use objc2::{MainThreadMarker, rc::Retained};
use objc2_app_kit::{NSEvent, NSScreen, NSView, NSWindow};
use objc2_foundation::{NSPoint, NSPointInRect};
use std::cell::OnceCell;
use tauri::{Manager, WebviewWindow};
use window::QuickPanel;

thread_local! {
    static PANEL: OnceCell<Retained<QuickPanel>> = const { OnceCell::new() };
}

pub(super) fn present(window: &WebviewWindow, center: bool) -> tauri::Result<()> {
    let app = window.app_handle().clone();
    window.with_webview(move |native| {
        let Some(mtm) = MainThreadMarker::new() else {
            return;
        };
        let existing = PANEL.with(|slot| slot.get().cloned());
        let panel = if let Some(panel) = existing {
            panel
        } else {
            // SAFETY: Tauri's with_webview callback runs on the main thread and lends a live
            // WKWebView (an NSView) and its NSWindow. Retain both before leaving the callback.
            let (Some(webview), Some(owner)) = (unsafe {
                (
                    Retained::retain(native.inner().cast::<NSView>()),
                    Retained::retain(native.ns_window().cast::<NSWindow>()),
                )
            }) else {
                return;
            };
            let handle = app.clone();
            let Some(panel) = QuickPanel::new(
                owner,
                webview,
                move || {
                    if handle.state::<crate::state::Session>().is_unlocked() {
                        handle.state::<super::FocusLost>().now();
                        super::hide(&handle);
                    }
                },
                mtm,
            ) else {
                return;
            };
            PANEL.with(|slot| {
                let _ = slot.set(panel.clone());
            });
            panel
        };
        let view = panel.attach_view();
        if center {
            let pointer = NSEvent::mouseLocation();
            let screen = NSScreen::screens(mtm)
                .iter()
                .find(|s| NSPointInRect(pointer, s.frame()));
            if let Some(screen) = screen {
                let bounds = screen.visibleFrame();
                let size = panel.frame().size;
                panel.setFrameOrigin(NSPoint::new(
                    bounds.origin.x + (bounds.size.width - size.width) / 2.,
                    bounds.origin.y + (bounds.size.height - size.height) / 2.,
                ));
            }
        }
        panel.makeKeyAndOrderFront(None);
        panel.makeFirstResponder(Some(view));
        super::shown(&app);
    })
}

pub(super) fn dismiss() {
    if let Some(panel) = PANEL.with(|slot| slot.get().cloned()) {
        panel.dismiss_view();
    }
}
