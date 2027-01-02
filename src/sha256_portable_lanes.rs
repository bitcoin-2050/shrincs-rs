// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Several SHA-256 compressions at once in plain Rust (FIPS 180-4, section 6.2.2), two
//! by two: the rounds of two independent blocks are written side by side, so that a
//! wide out-of-order processor runs them in parallel. The portable engine thereby gets part
//! of the independence between chains, trees and keys that the ARM lanes exploit.
//!
//! The one-block compression of `sha256_portable.rs` stays the reference; the tests of
//! `engine.rs` compare the two.
//!
//! The loops go by index: the tools of the machine-checked proofs do not read iterators.

#![expect(
    clippy::indexing_slicing,
    reason = "every loop stops at the length of what it reads and writes"
)]

use crate::engine::Block;
use crate::sha256_portable::{Sha256State, compress_block, compress_two_blocks};

/// Compresses, for every lane `i`, the blocks `block_groups[0][i]`, `block_groups[1][i]`,
/// … into `states[i]`: lanes two by two, an odd last lane alone.
pub(crate) fn compress_lanes<const LANES: usize>(
    states: &mut [Sha256State; LANES],
    block_groups: &[[Block; LANES]],
) {
    let mut group = 0;
    while group < block_groups.len() {
        compress_one_block_group(states, &block_groups[group]);
        group += 1;
    }
}

/// One block of each lane.
#[inline]
fn compress_one_block_group<const LANES: usize>(
    states: &mut [Sha256State; LANES],
    blocks: &[Block; LANES],
) {
    let (state_pairs, state_remainder) = states.as_chunks_mut::<2>();
    let (block_pairs, block_remainder) = blocks.as_chunks::<2>();
    let mut pair = 0;
    while pair < state_pairs.len() {
        compress_two_blocks(&mut state_pairs[pair], &block_pairs[pair]);
        pair += 1;
    }
    if !state_remainder.is_empty() {
        compress_block(&mut state_remainder[0], &block_remainder[0]);
    }
}
