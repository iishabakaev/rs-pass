//! Is the OS session locked (screen lock / lock screen)? Polled by the desktop auto-lock
//! watcher (`apps/desktop/src-tauri/src/autolock.rs`).
//! `None` = cannot tell (no logind on this Linux system, other platforms).

#[cfg(target_os = "macos")]
#[must_use]
pub fn is_locked() -> Option<bool> {
    macos::is_locked()
}

#[cfg(windows)]
#[must_use]
pub fn is_locked() -> Option<bool> {
    Some(windows::is_locked())
}

#[cfg(target_os = "linux")]
#[must_use]
pub fn is_locked() -> Option<bool> {
    linux::is_locked()
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
#[must_use]
pub fn is_locked() -> Option<bool> {
    None
}

/// logind's `LockedHint` of this session, set by GNOME, KDE and other lock screens. Asked
/// through `loginctl` (no D-Bus crate: zbus 5 pulls unmaintained crates, see `deny.toml`).
#[cfg(any(target_os = "linux", test))]
mod linux {
    use std::process::Command;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// No `loginctl` on this system: stop asking.
    static MISSING: AtomicBool = AtomicBool::new(false);

    #[cfg_attr(
        not(target_os = "linux"),
        expect(dead_code, reason = "tests build the parser on every OS")
    )]
    pub fn is_locked() -> Option<bool> {
        if MISSING.load(Ordering::Relaxed) {
            return None;
        }
        let session = std::env::var("XDG_SESSION_ID").unwrap_or_else(|_| "auto".to_owned());
        let output = Command::new("loginctl")
            .args(["show-session", &session, "--property=LockedHint", "--value"])
            .output();
        match output {
            Ok(out) if out.status.success() => parse(&out.stdout),
            Ok(_) => None,
            Err(e) => {
                if e.kind() == std::io::ErrorKind::NotFound {
                    MISSING.store(true, Ordering::Relaxed);
                }
                None
            }
        }
    }

    pub(super) fn parse(stdout: &[u8]) -> Option<bool> {
        match std::str::from_utf8(stdout).ok()?.trim() {
            "yes" => Some(true),
            "no" => Some(false),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn locked_hint_values() {
        assert_eq!(super::linux::parse(b"yes\n"), Some(true));
        assert_eq!(super::linux::parse(b"no\n"), Some(false));
        assert_eq!(super::linux::parse(b""), None);
    }
}

#[cfg(target_os = "macos")]
#[expect(
    unsafe_code,
    reason = "untyped CoreFoundation dictionary from CGSession"
)]
mod macos {
    use objc2_core_foundation::{CFBoolean, CFDictionary, CFRetained, CFString, CFType};
    use objc2_core_graphics::CGSessionCopyCurrentDictionary;

    /// `CGSSessionScreenIsLocked` in the current session dictionary; absent = unlocked.
    pub fn is_locked() -> Option<bool> {
        let session = CGSessionCopyCurrentDictionary()?;
        // SAFETY: `CFDictionary<K, V>` differs from the untyped `CFDictionary` only in
        // phantom type parameters (same CF object, same layout). Every value of a CF
        // dictionary is a CF object, so `V = CFType` holds; `get` compares keys with
        // CFEqual/CFHash, which accept any CF object, so a key of another type is harmless.
        let session: CFRetained<CFDictionary<CFString, CFType>> =
            unsafe { CFRetained::cast_unchecked(session) };
        let key = CFString::from_static_str("CGSSessionScreenIsLocked");
        let value = session.get(&key);
        Some(
            value
                .as_deref()
                .and_then(CFType::downcast_ref::<CFBoolean>)
                .is_some_and(CFBoolean::as_bool),
        )
    }
}

#[cfg(windows)]
#[expect(unsafe_code, reason = "Win32 desktop API")]
mod windows {
    use windows_sys::Win32::System::StationsAndDesktops::{
        CloseDesktop, DESKTOP_SWITCHDESKTOP, OpenInputDesktop,
    };

    /// The input desktop cannot be opened while the Winlogon (lock) desktop is active.
    pub fn is_locked() -> bool {
        // SAFETY: plain flags in, no pointers; the returned handle is either null or a
        // desktop handle owned here and closed below exactly once.
        let desktop = unsafe { OpenInputDesktop(0, 0, DESKTOP_SWITCHDESKTOP) };
        if desktop.is_null() {
            return true;
        }
        // SAFETY: `desktop` is a valid handle from `OpenInputDesktop`, not used afterwards.
        unsafe { CloseDesktop(desktop) };
        false
    }
}
