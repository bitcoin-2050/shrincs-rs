// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Several SHA-256 compressions at once in plain Rust (FIPS 180-4, section 6.2.2), two
//! by two: the rounds of two independent blocks are written side by side, so that a
//! wide out-of-order processor runs them in parallel. The portable engine thereby gets part
//! of the independence between chains, trees and keys that the ARM lanes exploit.
//!
//! The one-block compression of `sha256_portable.rs` stays the reference; the tests of
//! `engine.rs` compare the two.

use crate::earlier_forms::engine::Block;
use crate::earlier_forms::sha256_portable::{Sha256State, compress_block, compress_two_blocks};

/// Compresses, for every lane `i`, the blocks `block_groups[0][i]`, `block_groups[1][i]`,
/// … into `states[i]`: lanes two by two, an odd last lane alone.
pub(crate) fn compress_lanes<const LANES: usize>(
    states: &mut [Sha256State; LANES],
    block_groups: &[[Block; LANES]],
) {
    for block_group in block_groups {
        let (state_pairs, state_remainder) = states.as_chunks_mut::<2>();
        let (block_pairs, block_remainder) = block_group.as_chunks::<2>();
        for (state_pair, block_pair) in state_pairs.iter_mut().zip(block_pairs) {
            compress_two_blocks(state_pair, block_pair);
        }
        for (state, block) in state_remainder.iter_mut().zip(block_remainder) {
            compress_block(state, block);
        }
    }
}
