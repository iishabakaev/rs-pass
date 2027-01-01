//! Locks the vault after OS-wide idle time (settings), a system sleep or a screen lock, and
//! tells the UI via [`VaultLocked`].

use std::thread;
use std::time::{Duration, SystemTime};

use tauri::{AppHandle, Manager};
use tauri_specta::Event;

use crate::commands::vault::VaultLocked;
use crate::state::Session;

const TICK: Duration = Duration::from_secs(5);
/// Wall clock jumping this far past a tick means the machine was suspended.
const SLEEP_GAP: Duration = Duration::from_secs(30);

pub fn lock(app: &AppHandle) {
    crate::ssh_agent::refresh_keys(app);
    if app.state::<Session>().lock() {
        let _ = VaultLocked.emit(app);
        crate::bridge::broadcast(app, rs_pass_bridge::EventKind::Locked);
    }
}

pub fn spawn_watcher(app: AppHandle) {
    thread::spawn(move || {
        let mut last = SystemTime::now();
        loop {
            thread::sleep(TICK);
            let now = SystemTime::now();
            let gap = now.duration_since(last).unwrap_or_default();
            last = now;
            let session = app.state::<Session>();
            let lock_now = should_lock(
                session.is_unlocked(),
                cfg!(desktop),
                gap,
                &[
                    &|| session.travel_changed(),
                    &|| !cfg!(feature = "e2e") && screen_locked(),
                    &|| idle_too_long(&session),
                    &|| background_too_long(&app),
                ],
            );
            if lock_now {
                lock(&app);
            }
        }
    });
}

/// Locks after a sleep or the first `probe` that holds, in order. No probe runs while locked:
/// the screen-lock probe spawns `loginctl` on Linux.
fn should_lock(unlocked: bool, desktop: bool, gap: Duration, probes: &[&dyn Fn() -> bool]) -> bool {
    let slept = desktop && gap > TICK + SLEEP_GAP;
    unlocked && (slept || probes.iter().any(|probe| probe()))
}

/// Mobile: the UI runs the inactivity timer on touches and keys (`ui/src/app/AutoLock.tsx`).
#[cfg(mobile)]
fn idle_too_long(_: &Session) -> bool {
    false
}

#[cfg(desktop)]
fn idle_too_long(session: &Session) -> bool {
    let minutes = session.settings().auto_lock_minutes;
    if minutes == 0 {
        return false;
    }
    // OS idle time where available (X11/Wayland/macOS/Windows); else since unlock or the last
    // input the UI reported (`vault_activity`).
    let idle = os_idle_time().unwrap_or_else(|| session.since_activity());
    idle >= Duration::from_secs(u64::from(minutes) * 60)
}

#[cfg(desktop)]
fn screen_locked() -> bool {
    rs_pass_screen_lock::is_locked() == Some(true)
}

/// Mobile: the app locks when backgrounded (`background_too_long`).
#[cfg(mobile)]
fn screen_locked() -> bool {
    false
}

#[cfg(desktop)]
fn os_idle_time() -> Option<Duration> {
    system_idle_time::get_idle_time().ok()
}

/// Android only: its process runs on in the background (`crate::background`).
#[cfg(not(target_os = "android"))]
fn background_too_long(_: &AppHandle) -> bool {
    false
}

#[cfg(target_os = "android")]
fn background_too_long(app: &AppHandle) -> bool {
    app.state::<crate::mobile::Background>()
        .too_long(crate::mobile::now_ms(), crate::mobile::background_lock(app))
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::time::Duration;

    use crate::background::{Background, lock_after};
    use rs_pass_vault::Settings;

    use super::should_lock;

    #[test]
    fn probes_run_only_while_unlocked_and_stop_at_the_first_hit() {
        let calls = Cell::new(0);
        let probe = |hit: bool| {
            let calls = &calls;
            move || {
                calls.set(calls.get() + 1);
                hit
            }
        };
        let (miss, hit) = (probe(false), probe(true));
        let slept = Duration::from_secs(40);
        assert!(!should_lock(false, true, slept, &[&hit, &miss]));
        assert_eq!(calls.get(), 0, "no probe while locked");
        assert!(should_lock(true, true, slept, &[&hit]));
        assert_eq!(calls.get(), 0, "a sleep needs no probe");
        assert!(should_lock(
            true,
            true,
            Duration::ZERO,
            &[&miss, &hit, &miss]
        ));
        assert_eq!(calls.get(), 2);
        assert!(!should_lock(true, true, Duration::ZERO, &[&miss]));
    }

    #[test]
    fn a_paused_phone_checks_both_deadlines_and_travel_instead_of_desktop_sleep() {
        let gap = Duration::from_secs(40);
        let mobile = |settings, idle, away: i64, travel| {
            let b = Background::default();
            b.suspended(1);
            let after = lock_after(&settings, Duration::from_secs(idle));
            let now = 1 + away * 1000;
            let watch = should_lock(true, false, gap, &[&|| travel, &|| b.too_long(now, after)]);
            let resume = b.resumed(now, after);
            (watch, resume)
        };
        let defaults = Settings::default();
        let never = Settings {
            auto_lock_minutes: 0,
            background_lock_seconds: Settings::BACKGROUND_LOCK_NEVER,
            ..defaults
        };
        assert!(should_lock(true, true, gap, &[]));
        assert_eq!(mobile(defaults, 40, 40, false), (false, false));
        assert_eq!(mobile(never, 40, 40, false), (false, false));
        assert_eq!(mobile(never, 40, 40, true), (true, false));
        let background = Settings {
            background_lock_seconds: 30,
            ..never
        };
        assert_eq!(mobile(background, 40, 30, false), (true, true));
        let idle = Settings {
            auto_lock_minutes: 1,
            ..never
        };
        assert_eq!(mobile(idle, 40 + 25, 25, false), (true, true));
    }
}
