//! System clipboard owned by Rust: values are marked concealed (excluded from
//! clipboard history/monitors) and cleared after the configured delay if unchanged.

use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use arboard::Clipboard;
use zeroize::Zeroizing;

use crate::error::{CommandResult, internal};

#[derive(Debug, Default)]
pub struct SecureClipboard {
    inner: Arc<Mutex<State>>,
}

#[derive(Default)]
struct State {
    /// Kept alive: on X11 the owning process serves the selection.
    clipboard: Option<Clipboard>,
    /// What we wrote last, to clear only our own value.
    written: Option<Zeroizing<String>>,
    generation: u64,
}

impl std::fmt::Debug for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("State")
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

impl SecureClipboard {
    /// Writes `value`; clears it after `clear_after` unless replaced meanwhile. Zero = never.
    pub fn copy(&self, value: Zeroizing<String>, clear_after: Duration) -> CommandResult<()> {
        let generation = {
            let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let clipboard = state.clipboard()?;
            set_concealed(clipboard, &value)?;
            state.written = Some(value);
            state.generation += 1;
            state.generation
        };
        if !clear_after.is_zero() {
            let inner = Arc::clone(&self.inner);
            thread::spawn(move || {
                thread::sleep(clear_after);
                let mut state = inner.lock().unwrap_or_else(PoisonError::into_inner);
                if state.generation == generation {
                    state.clear_own();
                }
            });
        }
        Ok(())
    }

    /// Clears the clipboard if it still holds a value we wrote (on lock).
    pub fn clear_own(&self) {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear_own();
    }
}

impl State {
    fn clipboard(&mut self) -> CommandResult<&mut Clipboard> {
        if self.clipboard.is_none() {
            self.clipboard = Some(Clipboard::new().map_err(|e| internal(&e))?);
        }
        self.clipboard
            .as_mut()
            .ok_or_else(|| internal(&arboard::Error::ClipboardNotSupported))
    }

    fn clear_own(&mut self) {
        let Some(written) = self.written.take() else {
            return;
        };
        let Some(clipboard) = self.clipboard.as_mut() else {
            return;
        };
        let current = clipboard.get_text().map(Zeroizing::new);
        if current.is_ok_and(|c| *c == *written) {
            let _ = clipboard.clear();
        }
    }
}

fn set_concealed(clipboard: &mut Clipboard, value: &str) -> CommandResult<()> {
    let set = clipboard.set();
    #[cfg(target_os = "macos")]
    let set = arboard::SetExtApple::exclude_from_history(set);
    #[cfg(target_os = "windows")]
    let set = arboard::SetExtWindows::exclude_from_history(
        arboard::SetExtWindows::exclude_from_cloud(set),
    );
    #[cfg(all(unix, not(target_os = "macos")))]
    let set = arboard::SetExtLinux::exclude_from_history(set);
    set.text(value).map_err(|e| internal(&e))
}
