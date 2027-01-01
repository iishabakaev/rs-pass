//! Limits on secrets leaving an unlocked vault through desktop webview IPC or a CLI unlock
//! session (`docs/tech/threat-model.md` TM-003): an injected script must not be able to read
//! the whole vault quietly.

use std::collections::{BTreeSet, VecDeque};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use rs_pass_model::ItemId;

/// Sliding window for both limits.
pub const WINDOW: Duration = Duration::from_secs(60);
/// Reveals and copies per window before the master password is asked again.
pub const MAX_ACCESSES: usize = 20;
/// Distinct items whose secrets were revealed or copied within a window; reaching it locks.
pub const MAX_DISTINCT_ITEMS: usize = 8;
/// Distinct items since unlock or the last re-entry; beyond it the password is asked again,
/// so a slow script cannot drain the vault below the per-window limits.
pub const MAX_DISTINCT_PER_SESSION: usize = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    /// Ask for the master password (`vault_reauth`), then retry.
    Reauth,
    /// Lock the vault now.
    Lock,
}

#[derive(Debug, Default)]
pub struct SecretGuard(Mutex<State>);

#[derive(Debug, Default)]
struct State {
    accesses: VecDeque<(Instant, ItemId)>,
    session_items: BTreeSet<ItemId>,
    reauth_required: bool,
}

impl SecretGuard {
    /// Records one secret access to `item` at `now` and says whether it may proceed.
    pub fn check(&self, item: ItemId, now: Instant) -> Verdict {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        while state
            .accesses
            .front()
            .is_some_and(|(t, _)| now.duration_since(*t) >= WINDOW)
        {
            state.accesses.pop_front();
        }
        if state.reauth_required {
            return Verdict::Reauth;
        }
        state.accesses.push_back((now, item));
        let mut distinct: Vec<ItemId> = state.accesses.iter().map(|(_, id)| *id).collect();
        distinct.sort_unstable();
        distinct.dedup();
        if distinct.len() >= MAX_DISTINCT_ITEMS {
            state.accesses.clear();
            return Verdict::Lock;
        }
        let new_item = !state.session_items.contains(&item);
        if state.accesses.len() > MAX_ACCESSES
            || (new_item && state.session_items.len() >= MAX_DISTINCT_PER_SESSION)
        {
            state.accesses.pop_back();
            state.reauth_required = true;
            return Verdict::Reauth;
        }
        state.session_items.insert(item);
        Verdict::Allow
    }

    /// Secret leaving without an explicit reveal: a browser-extension fill or copy (user-initiated,
    /// origin-matched), or a value the webview shows when an item opens (note body, TOTP code).
    /// Counts only toward [`MAX_DISTINCT_PER_SESSION`], never toward the per-window limits.
    pub fn check_session(&self, item: ItemId) -> Verdict {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let new_item = !state.session_items.contains(&item);
        if state.reauth_required
            || (new_item && state.session_items.len() >= MAX_DISTINCT_PER_SESSION)
        {
            state.reauth_required = true;
            return Verdict::Reauth;
        }
        state.session_items.insert(item);
        Verdict::Allow
    }

    /// After a successful re-entry of the master password, or on lock/unlock.
    pub fn reset(&self) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = State::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(n: usize) -> Vec<ItemId> {
        (0..n).map(|_| ItemId::new_random()).collect()
    }

    #[test]
    fn repeated_access_to_one_item_asks_for_password_after_the_limit() {
        let guard = SecretGuard::default();
        let item = ItemId::new_random();
        let now = Instant::now();
        for _ in 0..MAX_ACCESSES {
            assert_eq!(guard.check(item, now), Verdict::Allow);
        }
        assert_eq!(guard.check(item, now), Verdict::Reauth);
        assert_eq!(guard.check(item, now + WINDOW * 2), Verdict::Reauth);
        guard.reset();
        assert_eq!(guard.check(item, now + WINDOW * 2), Verdict::Allow);
    }

    #[test]
    fn many_distinct_items_in_a_window_lock() {
        let guard = SecretGuard::default();
        let now = Instant::now();
        let items = ids(MAX_DISTINCT_ITEMS);
        for id in &items[..MAX_DISTINCT_ITEMS - 1] {
            assert_eq!(guard.check(*id, now), Verdict::Allow);
        }
        assert_eq!(
            guard.check(items[MAX_DISTINCT_ITEMS - 1], now),
            Verdict::Lock
        );
    }

    #[test]
    fn slow_reads_of_many_items_ask_for_password() {
        let guard = SecretGuard::default();
        let start = Instant::now();
        let items = ids(MAX_DISTINCT_PER_SESSION + 1);
        for (i, id) in items.iter().enumerate() {
            let minute = u32::try_from(i).expect("small");
            let verdict = guard.check(*id, start + WINDOW * minute);
            let expected = if i < MAX_DISTINCT_PER_SESSION {
                Verdict::Allow
            } else {
                Verdict::Reauth
            };
            assert_eq!(verdict, expected);
        }
    }

    #[test]
    fn session_checks_never_lock_and_share_the_session_cap() {
        let guard = SecretGuard::default();
        let items = ids(MAX_DISTINCT_PER_SESSION + 1);
        for id in &items[..MAX_DISTINCT_PER_SESSION] {
            assert_eq!(guard.check_session(*id), Verdict::Allow);
        }
        assert_eq!(
            guard.check_session(items[MAX_DISTINCT_PER_SESSION]),
            Verdict::Reauth
        );
        assert_eq!(guard.check(items[0], Instant::now()), Verdict::Reauth);
    }

    #[test]
    fn old_accesses_leave_the_window() {
        let guard = SecretGuard::default();
        let now = Instant::now();
        for id in ids(MAX_DISTINCT_ITEMS - 1) {
            assert_eq!(guard.check(id, now), Verdict::Allow);
        }
        let later = now + WINDOW;
        for id in ids(MAX_DISTINCT_ITEMS - 1) {
            assert_eq!(guard.check(id, later), Verdict::Allow);
        }
    }
}
