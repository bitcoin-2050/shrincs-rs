// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! A thread that runs one call on a stack of this test's own memory, painted beforehand, and copies
//! the registers as the call left them.

use std::ffi::c_void;
use std::hint::black_box;
use std::panic::{AssertUnwindSafe, catch_unwind};

use crate::registers::{REGISTERS_BYTES, registers_after};

/// What every register holds before the call. No secret of these tests has these bytes.
pub(crate) const REGISTER_MARK: u64 = 0xb7b7_b7b7_b7b7_b7b7;
use crate::subject::Subject;

/// The stack of the thread: far more than any call needs at any optimisation level.
pub(crate) const STACK_BYTES: usize = 4 * 1024 * 1024;
/// The alignment every system accepts for a thread's stack.
pub(crate) const STACK_ALIGNMENT_BYTES: usize = 64 * 1024;
/// The byte the stack is painted with, before the thread starts.
pub(crate) const PAINT_BYTE: u8 = 0xa5;
/// Kept between the start of the thread and the call, so that what the system runs when the thread
/// ends does not overwrite the frames the call left.
const MARGIN_BYTES: usize = 32 * 1024;

// POSIX (IEEE Std 1003.1-2024, `pthread_attr_setstack`), in every C library this test runs on;
// the `libc` crate does not declare it for every system.
unsafe extern "C" {
    pub(crate) fn pthread_attr_setstack(
        attributes: *mut libc::pthread_attr_t,
        stack_address: *mut c_void,
        stack_size_bytes: libc::size_t,
    ) -> libc::c_int;
}

/// A call of the library, run on the painted stack.
pub(crate) type LibraryCall = fn(&mut Subject);

/// The stack once the thread has ended.
pub(crate) struct PaintedStack {
    /// Its bytes, lowest address first.
    pub(crate) bytes: Vec<u8>,
    /// How far below its start the call went: the stack grows down, and the paint stays where it
    /// never reached.
    pub(crate) used_bytes: usize,
    /// Where the call started, as an offset into `bytes`: what lies below it, the call wrote.
    pub(crate) call_start_offset: usize,
    /// The registers as the call left them.
    pub(crate) registers: [u8; REGISTERS_BYTES],
}

impl PaintedStack {
    /// The part of the stack below the start of the call. What is above belongs to the system and to
    /// this test: with glibc, the block of the thread and the registers it was given.
    pub(crate) fn written_by_the_call(&self) -> &[u8] {
        &self.bytes[..self.call_start_offset]
    }
}

/// What the thread receives: the call, its subject, and where it records how it went.
struct ThreadWork<'subject> {
    call: LibraryCall,
    subject: &'subject mut Subject,
    /// The lowest address of the margin: the call's frames start below it.
    call_start_address: usize,
    has_panicked: bool,
    registers: [u8; REGISTERS_BYTES],
}

/// Runs `call` on a painted stack of its own; returns that stack once the thread has ended.
pub(crate) fn run_on_painted_stack(call: LibraryCall, subject: &mut Subject) -> PaintedStack {
    let mut memory = vec![PAINT_BYTE; STACK_BYTES + STACK_ALIGNMENT_BYTES];
    let misalignment = memory.as_ptr().addr() % STACK_ALIGNMENT_BYTES;
    let offset = (STACK_ALIGNMENT_BYTES - misalignment) % STACK_ALIGNMENT_BYTES;
    let stack_start = memory[offset..].as_mut_ptr();
    let mut work = ThreadWork {
        call,
        subject,
        call_start_address: 0,
        has_panicked: false,
        registers: [0; REGISTERS_BYTES],
    };
    run_thread(stack_start, &mut work);
    assert!(!work.has_panicked, "the call panicked");
    let bytes = memory[offset..offset + STACK_BYTES].to_vec();
    let used_bytes = used_stack_bytes(&bytes, stack_start.addr(), work.call_start_address);
    let call_start_offset = work.call_start_address.saturating_sub(stack_start.addr());
    PaintedStack {
        bytes,
        used_bytes,
        call_start_offset,
        registers: work.registers,
    }
}

/// Creates the thread on the stack at `stack_start`, and waits for its end.
fn run_thread(stack_start: *mut u8, work: &mut ThreadWork<'_>) {
    let work_pointer: *mut ThreadWork<'_> = work;
    // SAFETY: `attributes` and `thread` are written by `pthread_attr_init` and `pthread_create`
    // before any read; zeroed values are valid for these plain structures. The stack is
    // `STACK_BYTES` of memory owned by the caller, aligned to `STACK_ALIGNMENT_BYTES`, and not
    // touched by Rust code until the thread has been joined. `work_pointer` points at a value that
    // outlives the thread, which is joined before this function returns.
    unsafe {
        let mut attributes: libc::pthread_attr_t = std::mem::zeroed();
        assert_eq!(libc::pthread_attr_init(&raw mut attributes), 0);
        let stack_status =
            pthread_attr_setstack(&raw mut attributes, stack_start.cast(), STACK_BYTES);
        assert_eq!(stack_status, 0, "pthread_attr_setstack refused the stack");
        let mut thread: libc::pthread_t = std::mem::zeroed();
        let create_status = libc::pthread_create(
            &raw mut thread,
            &raw const attributes,
            start_the_thread,
            work_pointer.cast(),
        );
        assert_eq!(create_status, 0, "pthread_create failed");
        assert_eq!(libc::pthread_join(thread, std::ptr::null_mut()), 0);
        libc::pthread_attr_destroy(&raw mut attributes);
    }
}

/// The thread: a margin, then the call, kept from unwinding across the C boundary.
#[expect(clippy::large_stack_arrays, reason = "the margin is stack, on purpose")]
extern "C" fn run_below_a_margin(argument: *mut c_void) {
    // SAFETY: `run_thread` passes a pointer to its `ThreadWork`, which outlives this thread and is
    // not used elsewhere until the join.
    let work = unsafe { &mut *argument.cast::<ThreadWork<'_>>() };
    let margin = [PAINT_BYTE; MARGIN_BYTES];
    black_box(&margin);
    work.call_start_address = margin.as_ptr().addr();
    work.registers = registers_after(run_call, argument, REGISTER_MARK);
    // Read after the call, so that the margin cannot be dropped before it.
    black_box(&margin);
}

/// What the thread runs first. It is born with the registers of the one that made it, where this test may have a
/// secret: they are saved here, above what is searched, and the rest starts with a mark in each of them.
extern "C" fn start_the_thread(argument: *mut c_void) -> *mut c_void {
    registers_after(run_below_a_margin, argument, REGISTER_MARK);
    std::ptr::null_mut()
}

/// The call itself, a panic kept inside.
extern "C" fn run_call(argument: *mut c_void) {
    // SAFETY: `run_below_a_margin` passes the pointer it received, and does not touch the value
    // before this function returns.
    let work = unsafe { &mut *argument.cast::<ThreadWork<'_>>() };
    let call = work.call;
    let subject = &mut *work.subject;
    let outcome = catch_unwind(AssertUnwindSafe(|| call(subject)));
    work.has_panicked = outcome.is_err();
}

/// How deep below `call_start_address` the stack lost its paint.
fn used_stack_bytes(stack: &[u8], stack_start_address: usize, call_start_address: usize) -> usize {
    let painted_bytes = stack.iter().take_while(|byte| **byte == PAINT_BYTE).count();
    let deepest_address = stack_start_address + painted_bytes;
    call_start_address.saturating_sub(deepest_address)
}
