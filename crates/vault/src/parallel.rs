//! Independent work spread over a few threads: per-record (AEAD opens of many records) and
//! per-vault (open, sync round).

use std::num::NonZeroUsize;
use std::sync::{Mutex, PoisonError};
use std::thread;

use crate::Result;

/// Fewer records per thread cost more to spawn than they save.
const MIN_CHUNK: usize = 256;

/// Phones: leave cores to the UI and the system.
const MOBILE_THREADS: usize = 4;

fn threads(len: usize) -> usize {
    let cores = thread::available_parallelism().map_or(1, NonZeroUsize::get);
    let cap = if cfg!(any(target_os = "ios", target_os = "android")) {
        cores.min(MOBILE_THREADS)
    } else {
        cores
    };
    cap.min(len.div_ceil(MIN_CHUNK)).max(1)
}

/// `f` over consecutive chunks of `items`, one scoped thread per chunk; results in chunk
/// order. The first error in item order wins; outputs of the other chunks are dropped (each
/// output type wipes its own secrets on drop).
pub(crate) fn chunks<I: Sync, T: Send>(
    items: &[I],
    f: impl Fn(&[I]) -> Result<T> + Sync,
) -> Result<Vec<T>> {
    let n = threads(items.len());
    if n <= 1 {
        return Ok(vec![f(items)?]);
    }
    let size = items.len().div_ceil(n);
    thread::scope(|s| {
        let mut parts = items.chunks(size);
        let head = parts.next().unwrap_or_default();
        let f = &f;
        let rest: Vec<_> = parts.map(|chunk| s.spawn(move || f(chunk))).collect();
        let mut out = Vec::with_capacity(n);
        out.push(f(head)?);
        for handle in rest {
            match handle.join() {
                Ok(part) => out.push(part?),
                Err(panic) => std::panic::resume_unwind(panic),
            }
        }
        Ok(out)
    })
}

/// Vaults worked on at once, at most: each is its own file (verify, decrypt; parallel itself
/// on phone cores) or its own sync round (server timeouts up to 120 s), and a large account
/// does not open dozens of connections.
pub const VAULTS_AT_ONCE: usize = 4;

/// `f` for every item on up to [`VAULTS_AT_ONCE`] threads, each taking the next item when
/// done: a slow vault delays no other. Results in the order of `items`.
pub fn each_vault<I: Send, R: Send>(items: Vec<I>, f: impl Fn(I) -> R + Sync) -> Vec<R> {
    each_limited(items, VAULTS_AT_ONCE, f)
}

fn each_limited<I: Send, R: Send>(
    items: Vec<I>,
    limit: usize,
    f: impl Fn(I) -> R + Sync,
) -> Vec<R> {
    let workers = limit.min(items.len());
    let done = Mutex::new(Vec::with_capacity(items.len()));
    let queue = Mutex::new(items.into_iter().enumerate());
    let next = || queue.lock().unwrap_or_else(PoisonError::into_inner).next();
    thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                while let Some((i, item)) = next() {
                    let out = f(item);
                    let mut done = done.lock().unwrap_or_else(PoisonError::into_inner);
                    done.push((i, out));
                }
            });
        }
    });
    let mut done = done.into_inner().unwrap_or_else(PoisonError::into_inner);
    done.sort_unstable_by_key(|(i, _)| *i);
    done.into_iter().map(|(_, out)| out).collect()
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use super::*;
    use crate::Error;

    #[test]
    fn chunks_keep_item_order() -> Result<()> {
        let items: Vec<usize> = (0..10_000).collect();
        let parts = chunks(&items, |c| Ok(c.to_vec()))?;
        assert_eq!(parts.concat(), items);
        Ok(())
    }

    #[test]
    fn first_error_in_item_order_wins() {
        let items: Vec<usize> = (0..10_000).collect();
        let out = chunks(&items, |c| match c.iter().find(|i| *i % 3000 == 2999) {
            Some(i) => Err(Error::Io {
                op: if *i == 2999 { "first" } else { "later" },
                source: std::io::Error::other("x"),
            }),
            None => Ok(()),
        });
        assert!(matches!(out, Err(Error::Io { op: "first", .. })));
    }

    #[test]
    fn a_slow_vault_delays_no_other_and_at_most_limit_run_at_once() {
        let (running, peak) = (AtomicUsize::new(0), AtomicUsize::new(0));
        let finished = Mutex::new(Vec::new());
        let results = each_limited(vec![0, 1, 2, 3], 2, |i| {
            let now = running.fetch_add(1, Ordering::SeqCst) + 1;
            peak.fetch_max(now, Ordering::SeqCst);
            thread::sleep(Duration::from_millis(if i == 0 { 600 } else { 20 }));
            running.fetch_sub(1, Ordering::SeqCst);
            finished
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(i);
            i * 10
        });
        assert_eq!(results, [0, 10, 20, 30], "results in the order asked");
        assert_eq!(peak.load(Ordering::SeqCst), 2);
        let last = finished
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .last()
            .copied();
        assert_eq!(last, Some(0), "the others did not wait");
    }
}
