//! Background auto-lock of the mobile app (`docs/product/mobile.md` § Security), as a clock-free
//! state machine over the window lifecycle events.
//!
//! iOS (`tao`): `Suspended` is "will resign active", which also fires for Face ID, system sheets
//! (autofill, share, permission alerts), Control Center and notifications, with no event when the
//! app becomes active again; `Resumed` is "will enter foreground", sent only after a real
//! background. Android: `Suspended` / `Resumed` are activity pause / resume, always paired.

use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use rs_pass_vault::Settings;

/// Idle includes time in the background. Once expired, any pending suspension locks.
pub fn lock_after(settings: &Settings, idle: Duration) -> Option<Duration> {
    let background = settings.background_lock();
    if settings.auto_lock_minutes == 0 {
        return background;
    }
    let limit = Duration::from_mins(u64::from(settings.auto_lock_minutes));
    if idle >= limit {
        return Some(Duration::ZERO);
    }
    Some(background.map_or(limit, |after| after.min(limit)))
}

/// Wall-clock time (unix ms) of the last `Suspended`; 0 when none is pending. Wall clock: a
/// frozen process still sees the time it spent frozen.
#[derive(Debug, Default)]
pub struct Background(AtomicI64);

impl Background {
    /// The app left the active state. The latest one counts: on iOS an earlier one may belong
    /// to a Face ID or system sheet the user came back from without a `Resumed`.
    pub fn suspended(&self, now_ms: i64) {
        self.0.store(now_ms, Ordering::Relaxed);
    }

    /// Back from the background: whether to lock before the UI shows (`after`: the
    /// "lock in the background" setting; zero = always, `None` = never).
    pub fn resumed(&self, now_ms: i64, after: Option<Duration>) -> bool {
        let since = self.0.swap(0, Ordering::Relaxed);
        after
            .is_some_and(|after| since != 0 && now_ms.saturating_sub(since).max(0) >= millis(after))
    }

    /// Still in the background for `after`. Android only: its process keeps
    /// running in the background. On iOS a pending `Suspended` may be a sheet over the app in
    /// the foreground, and a real background freezes the process anyway.
    pub fn too_long(&self, now_ms: i64, after: Option<Duration>) -> bool {
        let since = self.0.load(Ordering::Relaxed);
        after
            .is_some_and(|after| since != 0 && now_ms.saturating_sub(since).max(0) >= millis(after))
    }
}

fn millis(d: Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: i64 = 1_000_000;
    const LOCK: i64 = 120_000;
    const AFTER: Option<Duration> = Some(Duration::from_mins(2));
    #[test]
    fn earlier_enabled_deadline_locks_on_return() {
        for (minutes, seconds, expected) in [
            (1, 900, Some(60)),
            (15, 30, Some(30)),
            (1, 0, Some(0)),
            (0, 30, Some(30)),
            (1, Settings::BACKGROUND_LOCK_NEVER, Some(60)),
            (0, Settings::BACKGROUND_LOCK_NEVER, None),
        ] {
            let settings = Settings {
                auto_lock_minutes: minutes,
                background_lock_seconds: seconds,
                ..Settings::default()
            };
            let after = lock_after(&settings, Duration::ZERO);
            assert_eq!(after, expected.map(Duration::from_secs));
        }
    }

    #[test]
    fn returning_without_input_preserves_idle_across_backgrounds() {
        let settings = Settings {
            auto_lock_minutes: 1,
            background_lock_seconds: 900,
            ..Settings::default()
        };
        let b = Background::default();
        b.suspended(T + 10_000);
        assert!(!b.resumed(T + 30_000, lock_after(&settings, Duration::from_secs(30))));
        b.suspended(T + 40_000);
        assert!(!b.too_long(
            T + 59_999,
            lock_after(&settings, Duration::from_millis(59_999))
        ));
        assert!(b.too_long(T + 60_000, lock_after(&settings, Duration::from_secs(60))));
        assert!(b.resumed(T + 65_000, lock_after(&settings, Duration::from_secs(65))));
    }

    #[test]
    fn short_background_does_not_lock() {
        let b = Background::default();
        b.suspended(T);
        assert!(!b.resumed(T + LOCK - 1, AFTER));
    }

    #[test]
    fn long_background_locks_once() {
        let b = Background::default();
        b.suspended(T);
        assert!(b.resumed(T + LOCK, AFTER));
        assert!(!b.resumed(T + 10 * LOCK, AFTER));
    }

    #[test]
    fn resumed_without_suspended_does_not_lock() {
        assert!(!Background::default().resumed(T, AFTER));
    }

    /// iOS: a Face ID or system sheet resigns active and the app becomes active again without
    /// `Resumed`; much later the user leaves for a few seconds. Only that background counts.
    #[test]
    fn sheet_without_resumed_does_not_count_toward_a_later_background() {
        let b = Background::default();
        b.suspended(T); // Face ID sheet
        let later = T + 10 * LOCK;
        b.suspended(later); // home screen
        assert!(!b.resumed(later + 5_000, AFTER));
    }

    #[test]
    fn at_once_locks_after_any_background() {
        let b = Background::default();
        b.suspended(T);
        assert!(b.resumed(T - 1, Some(Duration::ZERO)));
    }

    /// "Never" in the background still locks once the background outlasts the inactivity lock;
    /// with both on "never" nothing locks.
    #[test]
    fn never_in_background_falls_back_to_inactivity() {
        const MIN: i64 = 60_000;
        let settings = Settings {
            auto_lock_minutes: 15,
            background_lock_seconds: Settings::BACKGROUND_LOCK_NEVER,
            ..Settings::default()
        };
        let after = lock_after(&settings, Duration::ZERO);
        let b = Background::default();
        b.suspended(T);
        assert!(!b.resumed(T + 10 * MIN, after));
        b.suspended(T);
        assert!(b.too_long(T + 20 * MIN, after));
        assert!(b.resumed(T + 20 * MIN, after));

        let never = lock_after(
            &Settings {
                auto_lock_minutes: 0,
                ..settings
            },
            Duration::ZERO,
        );
        b.suspended(T);
        assert!(!b.too_long(T + 1_000 * MIN, never));
        assert!(!b.resumed(T + 1_000 * MIN, never));
    }

    #[test]
    fn too_long_while_still_suspended() {
        let b = Background::default();
        assert!(!b.too_long(T, AFTER));
        b.suspended(T);
        assert!(!b.too_long(T + LOCK - 1, AFTER));
        assert!(b.too_long(T + LOCK, AFTER));
        b.resumed(T + LOCK, AFTER);
        assert!(!b.too_long(T + 2 * LOCK, AFTER));
    }
}
