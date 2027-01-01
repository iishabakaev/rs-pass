//! Test-only global allocator for the heap-copy tests (`docs/tech/crypto.md` § Rules). A
//! test binary installs it with `#[global_allocator] static ALLOCATOR: Counting = Counting;`,
//! then checks a secret path with [`reallocs`] or [`frees_copy_of`]. Only the calling thread
//! is observed.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

thread_local! {
    static ARMED: Cell<bool> = const { Cell::new(false) };
    static REALLOCS: Cell<usize> = const { Cell::new(0) };
    /// Bytes looked for in blocks freed while armed; empty: no search.
    static WATCHED: Cell<&'static [u8]> = const { Cell::new(&[]) };
    static FREED_WATCHED: Cell<bool> = const { Cell::new(false) };
}

/// Counts `realloc` calls made by the current thread while armed, and notes whether a block
/// it frees while armed contains [`WATCHED`].
#[derive(Debug)]
pub struct Counting;

#[expect(
    unsafe_code,
    reason = "global allocator; every method forwards unchanged to `System`, `dealloc` first \
              compares the block through C `memcmp`"
)]
// SAFETY:
// Contract of `unsafe impl GlobalAlloc` (std `GlobalAlloc` docs): the methods must not
// unwind, and returned blocks must satisfy the layout contract of each method.
// Evidence:
// - AXIOM: `System` implements `GlobalAlloc` per its contract (std `System` docs); every
//   method below forwards its arguments unchanged to the same method of `System` and
//   returns its result unchanged, so each block's layout guarantees are `System`'s.
// - Every block is allocated and freed by `System` alone, so `dealloc`/`realloc` always
//   receive a pointer that `System` allocated with the stated layout (the caller's
//   precondition, passed through).
// - The extra work in `realloc` and `dealloc` cannot unwind: `LocalKey::try_with` returns
//   `Err` instead of panicking, the cells are const-initialized `Cell<bool>`/`Cell<usize>`/
//   `Cell<&[u8]>` without destructors (no allocation, no lazy registration), `wrapping_add`
//   cannot overflow, and `contains` only does bounded arithmetic and calls C `memcmp`, which
//   does not unwind.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller upholds `GlobalAlloc::alloc`'s precondition (non-zero size),
        // which is exactly `System.alloc`'s.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: as in `alloc`; same precondition as `System.alloc_zeroed`.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ARMED.try_with(Cell::get).unwrap_or(false) {
            let watched = WATCHED.try_with(Cell::get).unwrap_or(&[]);
            // SAFETY: the caller guarantees `ptr` is a block currently allocated with `layout`,
            // so it stays readable for `layout.size()` bytes until `System.dealloc` below.
            if unsafe { contains(ptr, layout.size(), watched) } {
                let _ = FREED_WATCHED.try_with(|f| f.set(true));
            }
        }
        // SAFETY: the caller guarantees `ptr` is a block currently allocated by this
        // allocator with `layout`; all such blocks come from `System` (see impl proof).
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if ARMED.try_with(Cell::get).unwrap_or(false) {
            let _ = REALLOCS.try_with(|n| n.set(n.get().wrapping_add(1)));
        }
        // SAFETY: the caller upholds `GlobalAlloc::realloc`'s preconditions (`ptr` allocated
        // here with `layout`, valid non-zero `new_size`); blocks come from `System`.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

/// Whether the `len` bytes at `block` contain `needle` (never for an empty `needle`).
///
/// # Safety
/// `block` must be valid for reads of `len` bytes.
#[expect(unsafe_code, reason = "reads a heap block about to be freed")]
unsafe fn contains(block: *const u8, len: usize, needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > len {
        return false;
    }
    (0..=len - needle.len()).any(|offset| {
        // SAFETY: `offset + needle.len() <= len`, so `block.add(offset)` stays in the block
        // and both ranges lie inside memory valid for reads (`block` for `len` bytes, the
        // caller's precondition; `needle` a live slice). C `memcmp` reads them as `unsigned
        // char`, which has no trap representations, so bytes Rust never initialized (spare
        // capacity) are fine to compare there.
        unsafe {
            libc::memcmp(
                block.add(offset).cast(),
                needle.as_ptr().cast(),
                needle.len(),
            ) == 0
        }
    })
}

/// Runs `f`; also returns how many reallocations the current thread made meanwhile.
pub fn reallocs<T>(f: impl FnOnce() -> T) -> (T, usize) {
    REALLOCS.with(|n| n.set(0));
    ARMED.with(|a| a.set(true));
    let out = f();
    ARMED.with(|a| a.set(false));
    (out, REALLOCS.with(Cell::get))
}

/// Runs `f`; true if the current thread freed a block containing `secret` meanwhile.
pub fn frees_copy_of<T>(secret: &'static [u8], f: impl FnOnce() -> T) -> (T, bool) {
    WATCHED.with(|w| w.set(secret));
    FREED_WATCHED.with(|f| f.set(false));
    ARMED.with(|a| a.set(true));
    let out = f();
    ARMED.with(|a| a.set(false));
    WATCHED.with(|w| w.set(&[]));
    (out, FREED_WATCHED.with(Cell::get))
}
