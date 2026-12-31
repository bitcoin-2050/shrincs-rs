// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Walking many Winternitz chains at once (`wots_tw_chain_iter`, `wots_c_chain_iter`).
//!
//! A chain step is one `F` call whose input is the previous step's output, so the steps
//! of one chain are sequential, but the chains of a key, and of several keys, are
//! independent. All chains walk in lockstep: at relative step `r`, every chain that
//! still has a step to make hashes once, and these hashes run as engine lanes side by
//! side (`engine.rs`).
//!
//! The chains are first sorted by the number of steps they make, longest first, so that
//! the chains still walking at step `r` are always the first ones: their blocks stay
//! contiguous, and each step hashes one contiguous slice without gathering.

use crate::earlier_forms::address::Address;
use crate::earlier_forms::engine::{Block, HashValue, MAX_LANES};
use crate::earlier_forms::tweakable::{TweakableHash, chain_value, f_block, set_chain_step};
use crate::params::{
    HASH_SIZE_BYTES, SHA256_BLOCK_SIZE_BYTES, WOTS_TW_CHAIN_COUNT, WOTS_TW_CHAIN_LAST_INDEX,
};
use crate::secret::{wipe_blocks, wipe_values};

/// The most steps a chain makes: both schemes have 16 values per chain (the WOTS+C
/// parameter is asserted equal in `params.rs`).
const MAX_STEPS: usize = WOTS_TW_CHAIN_LAST_INDEX as usize;
/// The most chains of one walk: the chains of one key per engine lane.
pub(crate) const MAX_WALKED_CHAINS: usize = MAX_LANES * WOTS_TW_CHAIN_COUNT;

/// Which chains walk, from where, and how far.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ChainWalk<'walk> {
    /// One address per key, with type, prefix and key pair set. Chain `i` belongs to
    /// key `i / chains_per_key`, whose chain index `i % chains_per_key` it takes; the
    /// hash index is filled in per step.
    pub(crate) key_addresses: &'walk [Address],
    /// Chains of each key (35 for WOTS-TW, 32 for WOTS+C).
    pub(crate) chains_per_key: usize,
    /// The index of each chain's starting value in its chain.
    pub(crate) start_indexes: &'walk [u8],
    /// The steps each chain makes; `start + steps` is at most the last index.
    pub(crate) step_counts: &'walk [u8],
    /// Whether the values walked are secrets, whose buffers are wiped at the end.
    pub(crate) secrecy: Secrecy,
}

/// Whether a walk handles secrets: a signer's chains below the signed index are; a
/// verifier's chains, from a published signature, are not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Secrecy {
    /// Published values: nothing to wipe.
    Public,
    /// Secret values: every buffer that held them is wiped.
    Secret,
}

/// The most chains of one key: a walk over one key uses buffers of this size.
pub(crate) const ONE_KEY_CHAINS: usize = WOTS_TW_CHAIN_COUNT;

/// The chains in walking order: their blocks, start indexes, original positions, and
/// the buffer of one step's outputs. `CAPACITY` is the most chains of the walk: the
/// buffers are zeroed once per walk, so they are sized to it.
struct SortedChains<const CAPACITY: usize> {
    blocks: [Block; CAPACITY],
    start_indexes: [u8; CAPACITY],
    positions: [u8; CAPACITY],
    outputs: [HashValue; CAPACITY],
    count: usize,
}

/// Walks every chain from its value in `values` for its number of steps, and leaves the
/// value reached in its place. Walks at most `CAPACITY` chains: the callers walk one key
/// (`ONE_KEY_CHAINS`), or one key per lane (`MAX_WALKED_CHAINS`).
pub(crate) fn walk_chains<const CAPACITY: usize>(
    hashes: &mut TweakableHash,
    walk: &ChainWalk<'_>,
    values: &mut [HashValue],
) {
    debug_assert!(values.len() <= CAPACITY);
    debug_assert_eq!(values.len(), walk.start_indexes.len());
    debug_assert_eq!(values.len(), walk.step_counts.len());
    debug_assert!(walk.key_addresses.len() * walk.chains_per_key >= values.len());
    let mut sorted = sort_longest_walks_first::<CAPACITY>(walk, values);
    let walking_counts = chains_walking_at_each_step(walk.step_counts);
    for (relative_step, walking_count) in (0_u32..).zip(walking_counts) {
        sorted.step(hashes, walking_count, relative_step);
    }
    let (walked_blocks, _) = sorted.blocks.split_at(sorted.count);
    for (block, position) in walked_blocks.iter().zip(sorted.positions) {
        // `positions` is a permutation of `0..values.len()`: the slot always exists.
        if let Some(value) = values.get_mut(usize::from(position)) {
            *value = chain_value(block);
        }
    }
    match walk.secrecy {
        Secrecy::Public => {}
        Secrecy::Secret => {
            wipe_blocks(&mut sorted.blocks);
            wipe_values(&mut sorted.outputs);
        }
    }
}

impl<const CAPACITY: usize> SortedChains<CAPACITY> {
    /// One step of the first `walking_count` chains: hash their blocks, then write each
    /// output back as the next input, with the next hash index.
    fn step(&mut self, hashes: &mut TweakableHash, walking_count: usize, relative_step: u32) {
        let walking_count = walking_count.min(self.count);
        let (walking_blocks, _) = self.blocks.split_at_mut(walking_count);
        let (outputs, _) = self.outputs.split_at_mut(walking_count);
        hashes.hash_blocks(walking_blocks, outputs);
        let next_steps = walking_blocks
            .iter_mut()
            .zip(&*outputs)
            .zip(&self.start_indexes);
        for ((block, output), start_index) in next_steps {
            let next_hash_index = u32::from(*start_index) + relative_step + 1;
            set_chain_step(block, next_hash_index, output);
        }
    }
}

/// The chains sorted by step count, longest first, ties in chain order (a stable
/// counting sort over the 16 possible counts), with their first blocks.
fn sort_longest_walks_first<const CAPACITY: usize>(
    walk: &ChainWalk<'_>,
    values: &[HashValue],
) -> SortedChains<CAPACITY> {
    let mut sorted = SortedChains {
        blocks: [[0; SHA256_BLOCK_SIZE_BYTES]; CAPACITY],
        start_indexes: [0; CAPACITY],
        positions: [0; CAPACITY],
        outputs: [[0; HASH_SIZE_BYTES]; CAPACITY],
        count: 0,
    };
    let mut slots = sorted
        .blocks
        .iter_mut()
        .zip(&mut sorted.start_indexes)
        .zip(&mut sorted.positions);
    for step_count in (0..=MAX_STEPS).rev() {
        let chains = (0_u8..)
            .zip(walk.step_counts)
            .zip(walk.start_indexes)
            .zip(values);
        for (((position, chain_steps), start_index), start_value) in chains {
            if usize::from(*chain_steps) != step_count {
                continue;
            }
            let Some(((block, sorted_start), sorted_position)) = slots.next() else {
                break;
            };
            let address = chain_address(walk, usize::from(position));
            *block = f_block(&address, start_value);
            set_chain_step(block, u32::from(*start_index), start_value);
            *sorted_start = *start_index;
            *sorted_position = position;
            sorted.count += 1;
        }
    }
    sorted
}

/// The address of chain `position`: its key's address with its chain index.
fn chain_address(walk: &ChainWalk<'_>, position: usize) -> Address {
    let key_number = position / walk.chains_per_key;
    let chain_in_key = position % walk.chains_per_key;
    let key_address = walk.key_addresses.get(key_number).copied();
    // Below `chains_per_key`, at most 35: the conversion never fails.
    let chain_index = u32::try_from(chain_in_key).unwrap_or(u32::MAX);
    key_address
        .unwrap_or(Address::EMPTY)
        .with_chain_index(chain_index)
}

/// For each relative step `r`, how many chains make more than `r` steps.
fn chains_walking_at_each_step(step_counts: &[u8]) -> [usize; MAX_STEPS] {
    let mut walking_counts = [0; MAX_STEPS];
    for chain_steps in step_counts {
        let steps_made = walking_counts.iter_mut().take(usize::from(*chain_steps));
        for walking_count in steps_made {
            *walking_count += 1;
        }
    }
    walking_counts
}
