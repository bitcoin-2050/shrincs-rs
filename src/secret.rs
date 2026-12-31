// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Overwriting secrets once they are no longer needed ("Implementation Notes": inputs
//! "should not be copied in memory unless securely erased afterwards").
//!
//! Without `unsafe` code there is no volatile write; the bytes are zeroed, then handed
//! to `std::hint::black_box`, which the optimizer must treat as a reader of the memory,
//! so the zeroing cannot be removed as a dead store. This is the usual best effort in
//! safe Rust, not a guarantee of the language.
//!
//! Copies the compiler makes on the stack (moves, spilled registers) are out of reach of a
//! wipe: the public functions that compute on secrets overwrite the stack their work used, once
//! it has returned ([`scrub_stack`]), and before that the registers through which the secrets came.
//!
//! The wiping test builds the library a second time with
//! `--cfg bitcoin2050_shrincs_control_without_wiping`: nothing is wiped then, and the same search
//! must find the secrets, or it proves nothing. Never build a signer that way.

use std::hint::black_box;
#[cfg(not(bitcoin2050_shrincs_control_without_wiping))]
use std::sync::atomic::{Ordering, compiler_fence};

#[cfg(not(bitcoin2050_shrincs_control_without_wiping))]
use crate::registers;

/// Bytes of stack [`scrub_stack`] overwrites: more than any computation on secrets uses below the
/// public function that called it, at every optimisation level the wiping test measures: at most 165,188
/// bytes, without optimisation and with the feature `parallel`, on a 64-bit ARM processor. That test refuses a
/// margin under 8 KiB. A thread that signs needs this much stack, and a little more: 256 KiB in the README.
#[cfg(not(bitcoin2050_shrincs_control_without_wiping))]
pub(crate) const STACK_SCRUB_BYTES: usize = 176 * 1024;

/// Zeroes `secret` in a way the optimizer keeps.
#[cfg(not(bitcoin2050_shrincs_control_without_wiping))]
pub(crate) fn wipe(secret: &mut [u8]) {
    secret.fill(0);
    black_box(&mut *secret);
    compiler_fence(Ordering::SeqCst);
}

/// Overwrites secret bytes of yours with zeroes: a seed, the bytes that a key was read from or written to. Then
/// the registers of the processor, through which they came. The crate wipes its own copies, and cannot know
/// when you no longer need yours.
///
/// ```
/// let mut seed = [7; 48];
/// bitcoin2050_shrincs::wipe(&mut seed);
/// assert_eq!(seed, [0; 48]);
/// ```
pub fn wipe_bytes(secret: &mut [u8]) {
    wipe(secret);
    #[cfg(not(bitcoin2050_shrincs_control_without_wiping))]
    clean_every_register();
}

/// Code without `unsafe` reaches the low halves of the AVX registers of x86-64. The high ones are zeroed by the
/// instructions themselves, in the builds that have an engine on them.
#[cfg(not(bitcoin2050_shrincs_control_without_wiping))]
fn clean_every_register() {
    registers::clean_registers();
    #[cfg(all(feature = "x86-avx2", target_arch = "x86_64"))]
    if let Some(lanes) = crate::avx2_lanes::Avx2Lanes::detected() {
        lanes.clear_registers();
    }
}

/// The control of the wiping test: nothing is zeroed.
#[cfg(bitcoin2050_shrincs_control_without_wiping)]
pub(crate) fn wipe(secret: &mut [u8]) {
    black_box(secret);
}

/// Overwrites the [`STACK_SCRUB_BYTES`] of stack below the caller's frame. Called by a public
/// function once its computation on secrets has returned: the frames of that computation, now
/// free, lie where this function's frame goes. The registers are cleaned first: a function that is called
/// saves some of them on the stack.
#[cfg(not(bitcoin2050_shrincs_control_without_wiping))]
#[inline(never)]
pub(crate) fn scrub_stack() {
    clean_every_register();
    write_over_the_stack();
}

/// Never inlined, so that its area really is below.
#[cfg(not(bitcoin2050_shrincs_control_without_wiping))]
#[inline(never)]
#[expect(
    clippy::large_stack_arrays,
    reason = "the area overwritten is the stack itself"
)]
fn write_over_the_stack() {
    let mut area = [0_u8; STACK_SCRUB_BYTES];
    wipe(&mut area);
}

/// The control of the wiping test: the stack is left as the computation left it.
#[cfg(bitcoin2050_shrincs_control_without_wiping)]
pub(crate) fn scrub_stack() {}

/// Zeroes many 16-byte secrets.
pub(crate) fn wipe_values(secrets: &mut [[u8; 16]]) {
    wipe(secrets.as_flattened_mut());
}

/// Zeroes blocks that held secrets.
pub(crate) fn wipe_blocks(blocks: &mut [[u8; 64]]) {
    wipe(blocks.as_flattened_mut());
}
