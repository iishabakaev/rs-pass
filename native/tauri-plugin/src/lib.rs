//! Tauri plugin `rs-pass`: OS glue the mobile shell calls from Rust only; nothing is exposed to
//! the webview (`docs/tech/mobile.md` § Tauri plugin `rs-pass`). Kotlin side:
//! `native/android-autofill`, Swift side: `native/ios-plugin`.

#[cfg(mobile)]
mod mobile;

#[cfg(any(mobile, test))]
mod key_error;

#[cfg(any(mobile, test))]
mod diagnostic;

#[cfg(mobile)]
pub use key_error::{KeyError, KeyErrorKind, KeySource};

#[cfg(mobile)]
pub use mobile::{AutofillStatus, BiometricStatus, Error, Identity, Mobile, MobileExt};

/// Registers the Kotlin / Swift plugin class; a no-op plugin on desktop.
#[must_use]
pub fn init<R: tauri::Runtime>() -> tauri::plugin::TauriPlugin<R> {
    let builder = tauri::plugin::Builder::new("rs-pass");
    #[cfg(mobile)]
    let builder = builder.setup(|app, api| {
        use tauri::Manager;
        app.manage(mobile::register(&api)?);
        Ok(())
    });
    builder.build()
}

#[cfg(target_os = "ios")]
pub use mobile::AttachmentFolder;
