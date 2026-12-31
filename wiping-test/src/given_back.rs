// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! What a block of memory holds when it is given back to the system: nobody can look at it later.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

/// The two secrets of a key are side by side, in a block of their own.
pub(crate) const SECRETS_BYTES: usize = 32;

thread_local! {
    static IS_WATCHED: Cell<bool> = const { Cell::new(false) };
    static LAST_BLOCK: Cell<Option<[u8; SECRETS_BYTES]>> = const { Cell::new(None) };
}

/// The memory of the system, and a look at the blocks of that size while a thread is watched.
struct WatchedMemory;

#[global_allocator]
static MEMORY: WatchedMemory = WatchedMemory;

// SAFETY: the system does the work, with what it is given.
unsafe impl GlobalAlloc for WatchedMemory {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller keeps the promises that both functions ask for.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        if layout.size() == SECRETS_BYTES && IS_WATCHED.get() {
            // SAFETY: the block has this size, and is the caller's until the line after.
            LAST_BLOCK.set(Some(unsafe {
                block.cast::<[u8; SECRETS_BYTES]>().read_volatile()
            }));
        }
        // SAFETY: as above.
        unsafe { System.dealloc(block, layout) }
    }
}

/// What the last block of [`SECRETS_BYTES`] that `work` gives back holds at that moment.
pub(crate) fn secrets_given_back_by(work: impl FnOnce()) -> Option<[u8; SECRETS_BYTES]> {
    IS_WATCHED.set(true);
    work();
    IS_WATCHED.set(false);
    LAST_BLOCK.take()
}
