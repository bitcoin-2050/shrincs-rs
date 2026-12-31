// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The stacks of the threads that the library opens for a call, kept once these threads have ended.
//!
//! The system takes the stack of a thread away when it ends. So this program has a `pthread_create` of its own, which
//! the standard library calls like that of the system: for the threads opened by a call that is watched, it gives
//! painted memory of this test as the stack, then hands over to the system.

use std::cell::RefCell;
use std::ffi::{CStr, c_void};

use crate::painted_stack::{PAINT_BYTE, STACK_ALIGNMENT_BYTES, STACK_BYTES, pthread_attr_setstack};

/// What a thread runs.
type ThreadStart = extern "C" fn(*mut c_void) -> *mut c_void;
/// `pthread_create`, as POSIX declares it.
type ThreadCreation = unsafe extern "C" fn(
    *mut libc::pthread_t,
    *const libc::pthread_attr_t,
    ThreadStart,
    *mut c_void,
) -> libc::c_int;

/// The memory of one stack, and the part of it that the thread was given.
struct WorkerStack {
    memory: Vec<u8>,
    offset: usize,
}

std::thread_local! {
    /// The stacks given to the threads that this thread opened, while a call is watched.
    static WATCHED: RefCell<Option<Vec<WorkerStack>>> = const { RefCell::new(None) };
}

/// Runs the call on this thread; returns the stack of each thread that it opened, all of which have ended.
pub(crate) fn stacks_of_the_threads_opened_by(call: impl FnOnce()) -> Vec<Vec<u8>> {
    WATCHED.set(Some(Vec::new()));
    call();
    let stacks = WATCHED.take().unwrap_or_default();
    stacks
        .into_iter()
        .map(|stack| stack.memory[stack.offset..stack.offset + STACK_BYTES].to_vec())
        .collect()
}

/// A painted stack kept for the threads of this call, or `None` when no call is watched here. Returns its lowest
/// address.
fn next_painted_stack() -> Option<*mut c_void> {
    WATCHED.with_borrow_mut(|watched| {
        let stacks = watched.as_mut()?;
        let mut memory = vec![PAINT_BYTE; STACK_BYTES + STACK_ALIGNMENT_BYTES];
        let misalignment = memory.as_ptr().addr() % STACK_ALIGNMENT_BYTES;
        let offset = (STACK_ALIGNMENT_BYTES - misalignment) % STACK_ALIGNMENT_BYTES;
        let lowest_address = memory[offset..].as_mut_ptr().cast();
        // Moving the vector does not move what it holds.
        stacks.push(WorkerStack { memory, offset });
        Some(lowest_address)
    })
}

/// The address of the function of the C library that one of this file hides.
fn function_of_the_system(name: &CStr) -> *mut c_void {
    // SAFETY: the name is a C string, and `RTLD_NEXT` asks for the next library that has it.
    let address = unsafe { libc::dlsym(libc::RTLD_NEXT, name.as_ptr()) };
    assert!(!address.is_null(), "the system has no {name:?}");
    address
}

/// The `pthread_create` of the system, which this one hides.
fn thread_creation_of_the_system() -> ThreadCreation {
    let address = function_of_the_system(c"pthread_create");
    // SAFETY: the function of the C library has the type that POSIX gives it.
    unsafe { std::mem::transmute::<*mut c_void, ThreadCreation>(address) }
}

/// Opens a thread as the system does, on a painted stack when the call that opens it is watched.
///
/// # Safety
///
/// The conditions of `pthread_create` (IEEE Std 1003.1-2024).
#[unsafe(no_mangle)]
unsafe extern "C" fn pthread_create(
    thread: *mut libc::pthread_t,
    attributes: *const libc::pthread_attr_t,
    start: ThreadStart,
    argument: *mut c_void,
) -> libc::c_int {
    let create = thread_creation_of_the_system();
    let Some(stack) = next_painted_stack() else {
        // SAFETY: the caller keeps the conditions of `pthread_create`.
        return unsafe { create(thread, attributes, start, argument) };
    };
    // SAFETY: `own_attributes` is written by `pthread_attr_init` before any read, and zeroes are valid for this plain
    // structure. The stack is `STACK_BYTES` of memory that lives until the threads of the call have ended, since the
    // library joins them before it returns. The caller keeps the other conditions. Its attributes only chose the size
    // of the stack, which is larger here.
    unsafe {
        let mut own_attributes: libc::pthread_attr_t = std::mem::zeroed();
        assert_eq!(libc::pthread_attr_init(&raw mut own_attributes), 0);
        let status = pthread_attr_setstack(&raw mut own_attributes, stack, STACK_BYTES);
        assert_eq!(status, 0, "pthread_attr_setstack refused the stack");
        let answer = create(thread, &raw const own_attributes, start, argument);
        libc::pthread_attr_destroy(&raw mut own_attributes);
        answer
    }
}

/// The size of the guard page below a stack, which is one page when the system says that there is none.
///
/// The C library of GNU keeps no such page for a stack that the program gives, and the standard library then refuses to
/// start its thread. It asks only to tell an overflow from another fault, and no call comes near the end of these stacks.
///
/// # Safety
///
/// The conditions of `pthread_attr_getguardsize` (IEEE Std 1003.1-2024).
#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[unsafe(no_mangle)]
unsafe extern "C" fn pthread_attr_getguardsize(
    attributes: *const libc::pthread_attr_t,
    guard_size_bytes: *mut libc::size_t,
) -> libc::c_int {
    type GuardSize =
        unsafe extern "C" fn(*const libc::pthread_attr_t, *mut libc::size_t) -> libc::c_int;
    const PAGE_BYTES: libc::size_t = 4096;
    let address = function_of_the_system(c"pthread_attr_getguardsize");
    // SAFETY: the function of the C library has the type that POSIX gives it, and the caller keeps its conditions: the
    // size can be read once it has answered, and written.
    unsafe {
        let guard_size = std::mem::transmute::<*mut c_void, GuardSize>(address);
        let answer = guard_size(attributes, guard_size_bytes);
        if answer == 0 && *guard_size_bytes == 0 {
            *guard_size_bytes = PAGE_BYTES;
        }
        answer
    }
}
