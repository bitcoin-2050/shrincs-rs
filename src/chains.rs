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

use crate::address::Address;
use crate::engine::{Block, HashValue, MAX_LANES};
use crate::params::{
    HASH_SIZE_BYTES, SHA256_BLOCK_SIZE_BYTES, WOTS_TW_CHAIN_COUNT, WOTS_TW_CHAIN_LAST_INDEX,
};
use crate::secret::{wipe_blocks, wipe_values};
use crate::tweakable::{TweakableHash, chain_value, f_block, set_chain_step};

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
    let mut sorted = sort_and_walk::<CAPACITY>(hashes, *walk, values);
    match walk.secrecy {
        Secrecy::Public => {}
        Secrecy::Secret => {
            wipe_blocks(&mut sorted.blocks);
            wipe_values(&mut sorted.outputs);
        }
    }
}

/// `walk_chains` for a verifier, whose chains come from a published signature.
pub(crate) fn walk_public_chains<const CAPACITY: usize>(
    hashes: &mut TweakableHash,
    walk: ChainWalk<'_>,
    values: &mut [HashValue],
) {
    let _nothing_to_wipe = sort_and_walk::<CAPACITY>(hashes, walk, values);
}

/// The walk itself. The buffers it used come back: the caller wipes them if it must.
#[expect(
    clippy::indexing_slicing,
    reason = "one count for each of the `MAX_STEPS` steps"
)]
fn sort_and_walk<const CAPACITY: usize>(
    hashes: &mut TweakableHash,
    walk: ChainWalk<'_>,
    values: &mut [HashValue],
) -> SortedChains<CAPACITY> {
    debug_assert!(values.len() <= CAPACITY);
    debug_assert_eq!(values.len(), walk.start_indexes.len());
    debug_assert_eq!(values.len(), walk.step_counts.len());
    debug_assert!(walk.key_addresses.len() * walk.chains_per_key >= values.len());
    let mut sorted = sort_longest_walks_first::<CAPACITY>(walk, values);
    let walking_counts = chains_walking_at_each_step(walk.step_counts);
    let mut relative_step = 0;
    while relative_step < MAX_STEPS {
        sorted.step(hashes, walking_counts[relative_step], relative_step);
        relative_step += 1;
    }
    sorted.give_back(values);
    sorted
}

/// `count`, or `limit` when `count` is above it.
fn at_most(count: usize, limit: usize) -> usize {
    if count > limit {
        return limit;
    }
    count
}

/// How many chains walk: those that have a value, a start index and a step count.
fn chain_count(walk: ChainWalk<'_>, values: &[HashValue]) -> usize {
    let started = at_most(values.len(), walk.start_indexes.len());
    at_most(started, walk.step_counts.len())
}

impl<const CAPACITY: usize> SortedChains<CAPACITY> {
    /// Puts the chain `position` after those already sorted, with its first block. A chain that
    /// finds every place taken is left out.
    #[expect(
        clippy::indexing_slicing,
        clippy::cast_possible_truncation,
        reason = "`position` is below `chain_count`, `slot` below `CAPACITY`, which is at most 140"
    )]
    fn append(&mut self, walk: ChainWalk<'_>, position: usize, value: &HashValue) {
        let slot = self.count;
        if slot >= CAPACITY {
            return;
        }
        let start_index = walk.start_indexes[position];
        let address = chain_address(walk, position);
        let mut block = f_block(&address, value);
        set_chain_step(&mut block, u32::from(start_index), value);
        self.blocks[slot] = block;
        self.start_indexes[slot] = start_index;
        self.positions[slot] = position as u8;
        self.count = slot + 1;
    }

    /// The chains sorted, never more than there are places.
    fn sorted_count(&self) -> usize {
        at_most(self.count, CAPACITY)
    }

    /// One step of the first `walking_count` chains, or of all of them when they are fewer: hash
    /// their blocks, then write each output back as the next input, with the next hash index.
    #[expect(
        clippy::indexing_slicing,
        clippy::cast_possible_truncation,
        reason = "no more chains walk than there are, and a walk has at most 15 steps"
    )]
    fn step(&mut self, hashes: &mut TweakableHash, walking_count: usize, relative_step: usize) {
        let walking_count = at_most(walking_count, self.sorted_count());
        hashes.hash_blocks(
            &self.blocks[..walking_count],
            &mut self.outputs[..walking_count],
        );
        let mut slot = 0;
        while slot < walking_count {
            let next_hash_index = u32::from(self.start_indexes[slot]) + relative_step as u32 + 1;
            set_chain_step(&mut self.blocks[slot], next_hash_index, &self.outputs[slot]);
            slot += 1;
        }
    }

    /// Writes the value each chain reached at the place it had before the sort.
    #[expect(
        clippy::indexing_slicing,
        reason = "`slot` is below `CAPACITY`, `position` below the number of values"
    )]
    fn give_back(&self, values: &mut [HashValue]) {
        let sorted_count = self.sorted_count();
        let mut slot = 0;
        while slot < sorted_count {
            let position = usize::from(self.positions[slot]);
            if position < values.len() {
                values[position] = chain_value(&self.blocks[slot]);
            }
            slot += 1;
        }
    }
}

/// The chains sorted by step count, longest first, ties in chain order (a stable
/// counting sort over the 16 possible counts), with their first blocks.
#[expect(
    clippy::indexing_slicing,
    reason = "`position` is below the number of values and of step counts"
)]
fn sort_longest_walks_first<const CAPACITY: usize>(
    walk: ChainWalk<'_>,
    values: &[HashValue],
) -> SortedChains<CAPACITY> {
    let mut sorted = SortedChains {
        blocks: [[0; SHA256_BLOCK_SIZE_BYTES]; CAPACITY],
        start_indexes: [0; CAPACITY],
        positions: [0; CAPACITY],
        outputs: [[0; HASH_SIZE_BYTES]; CAPACITY],
        count: 0,
    };
    let chain_count = chain_count(walk, values);
    let mut step_count = MAX_STEPS + 1;
    while step_count > 0 {
        step_count -= 1;
        let mut position = 0;
        while position < chain_count {
            if usize::from(walk.step_counts[position]) == step_count {
                sorted.append(walk, position, &values[position]);
            }
            position += 1;
        }
    }
    sorted
}

/// The address of chain `position`: its key's address with its chain index. A chain whose
/// key has no address gets the empty one.
#[expect(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    reason = "`key_number` is below the number of addresses, and a key has at most 35 chains"
)]
fn chain_address(walk: ChainWalk<'_>, position: usize) -> Address {
    if walk.chains_per_key == 0 {
        return Address::EMPTY;
    }
    let key_number = position / walk.chains_per_key;
    let chain_in_key = position % walk.chains_per_key;
    if key_number >= walk.key_addresses.len() {
        return Address::EMPTY;
    }
    walk.key_addresses[key_number].with_chain_index(chain_in_key as u32)
}

/// For each relative step `r`, how many chains make more than `r` steps.
#[expect(
    clippy::indexing_slicing,
    reason = "`step` is below `MAX_STEPS`, `chain` below the number of step counts"
)]
fn chains_walking_at_each_step(step_counts: &[u8]) -> [usize; MAX_STEPS] {
    let mut walking_counts = [0; MAX_STEPS];
    let mut chain = 0;
    while chain < step_counts.len() {
        let chain_steps = at_most(usize::from(step_counts[chain]), MAX_STEPS);
        let mut step = 0;
        while step < chain_steps {
            walking_counts[step] += 1;
            step += 1;
        }
        chain += 1;
    }
    walking_counts
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{ProptestConfig, any, prop, proptest};

    use super::{
        ChainWalk, MAX_STEPS, SortedChains, chain_address, chains_walking_at_each_step,
        sort_longest_walks_first, walk_chains,
    };
    use crate::address::{Address, AddressPrefix, HASH_INDEX_OFFSET};
    use crate::engine::{HashEngine, HashValue};
    use crate::sha256_stream::tests::every_engine;
    use crate::tweakable::TweakableHash;

    /// One chain at a time, one `F` call per step: `wots_c_chain_iter` as written.
    fn one_chain_at_a_time(
        hashes: &mut TweakableHash,
        chain_address: Address,
        start_index: u8,
        step_count: u8,
        start_value: HashValue,
    ) -> HashValue {
        let mut value = start_value;
        for hash_index in start_index..start_index + step_count {
            let mut address_bytes = *chain_address.as_bytes();
            address_bytes[HASH_INDEX_OFFSET..]
                .copy_from_slice(&u32::from(hash_index).to_be_bytes());
            let step_address = Address::from_bytes_for_tests(address_bytes);
            value = hashes.chain_hash(&step_address, &value);
        }
        value
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(128))]

        /// Any start indexes and step counts: the lockstep walk gives what walking each
        /// chain alone gives, with exactly one compression per step.
        #[test]
        fn derived_lockstep_walk_equals_one_chain_at_a_time(
            pk_seed in any::<[u8; 16]>(),
            starts_and_steps in prop::collection::vec((0_u8..16, 0_u8..16), 35),
            start_values in prop::collection::vec(any::<[u8; 16]>(), 35),
        ) {
            let start_indexes: [u8; 35] = std::array::from_fn(|chain| starts_and_steps[chain].0);
            let step_counts: [u8; 35] = std::array::from_fn(|chain| {
                let (start, steps) = starts_and_steps[chain];
                steps.min(15 - start)
            });
            let start_values: [HashValue; 35] = start_values.try_into().unwrap();
            let prefix = AddressPrefix { height: 2, index: 99 };
            let chain_address = Address::wots_tw_hash(prefix, 5, 0);
            for engine in every_engine() {
                let mut hashes = TweakableHash::new(HashEngine::new(engine), &pk_seed);
                let walk = ChainWalk {
                    key_addresses: &[chain_address],
                    chains_per_key: 35,
                    start_indexes: &start_indexes,
                    step_counts: &step_counts,
                    secrecy: super::Secrecy::Public,
                };
                let mut walked = start_values;
                walk_chains::<35>(&mut hashes, &walk, &mut walked);
                let total_steps: u64 = step_counts.iter().map(|steps| u64::from(*steps)).sum();
                assert_eq!(hashes.compressions(), 1 + total_steps);
                for chain in 0..35 {
                    let address = chain_address.with_chain_index(u32::try_from(chain).unwrap());
                    let alone = one_chain_at_a_time(&mut hashes, address, start_indexes[chain], step_counts[chain], start_values[chain]);
                    assert_eq!(walked[chain], alone, "chain {chain}");
                }
            }
        }
    }

    /// Chains that make no step keep their start value and cost nothing.
    #[test]
    fn neutral_chains_without_steps_keep_their_values() {
        let start_values: [HashValue; 32] =
            std::array::from_fn(|chain| [u8::try_from(chain).unwrap(); 16]);
        let walk = ChainWalk {
            key_addresses: &[Address::wots_c_hash(
                AddressPrefix {
                    height: 250,
                    index: 3,
                },
                0,
            )],
            chains_per_key: 32,
            start_indexes: &[15; 32],
            step_counts: &[0; 32],
            secrecy: super::Secrecy::Secret,
        };
        let mut hashes = TweakableHash::new(
            HashEngine::new(crate::engine::Sha256Engine::fastest()),
            &[1; 16],
        );
        let mut walked = start_values;
        walk_chains::<35>(&mut hashes, &walk, &mut walked);
        assert_eq!(walked, start_values);
        assert_eq!(hashes.compressions(), 1);
    }

    /// The steps of the chains of the tests below: chain 1 walks further than chain 0.
    const TWO_CHAINS_STEPS: [u8; 2] = [1, 2];

    /// Two chains of one key that start at their first value.
    const fn two_chains<'walk>(
        key_addresses: &'walk [Address],
        start_indexes: &'walk [u8],
    ) -> ChainWalk<'walk> {
        ChainWalk {
            key_addresses,
            chains_per_key: 2,
            start_indexes,
            step_counts: &TWO_CHAINS_STEPS,
            secrecy: super::Secrecy::Secret,
        }
    }

    fn hashes_of_a_test_key() -> TweakableHash {
        TweakableHash::new(
            HashEngine::new(crate::engine::Sha256Engine::fastest()),
            &[1; 16],
        )
    }

    /// A count above the chains sorted hashes these chains and no other: neither the free places
    /// nor what is past the end of the buffers.
    #[test]
    fn breaking_a_step_of_more_chains_than_sorted_hashes_the_sorted_ones() {
        let mut hashes = hashes_of_a_test_key();
        let walk = two_chains(&[Address::EMPTY], &[0; 2]);
        let mut sorted: SortedChains<3> = sort_longest_walks_first(walk, &[[7; 16]; 2]);
        let free_place = sorted.blocks[2];
        for walking_count in [3, 4, usize::MAX] {
            let compressions_before = hashes.compressions();
            sorted.step(&mut hashes, walking_count, 0);
            assert_eq!(hashes.compressions(), compressions_before + 2);
            assert_eq!(sorted.blocks[2], free_place);
        }
    }

    /// More chains than places: the longest walks take the places, the others keep their value.
    #[test]
    fn breaking_a_chain_without_a_place_is_left_out() {
        let walk = two_chains(&[Address::EMPTY], &[0; 2]);
        let mut values = [[7; 16], [8; 16]];
        let sorted: SortedChains<1> = sort_longest_walks_first(walk, &values);
        assert_eq!(sorted.count, 1);
        assert_eq!(sorted.positions, [1]);
        sorted.give_back(&mut values[..1]);
        assert_eq!(values, [[7; 16], [8; 16]]);
    }

    /// A walk whose lists have different lengths has the chains of the shortest one.
    #[test]
    fn breaking_a_chain_without_a_value_or_a_start_index_does_not_walk() {
        let sorted_count = |walk, values: &[HashValue]| {
            let sorted: SortedChains<3> = sort_longest_walks_first(walk, values);
            sorted.count
        };
        let two_start_indexes = two_chains(&[Address::EMPTY], &[0; 2]);
        let one_start_index = two_chains(&[Address::EMPTY], &[0; 1]);
        let three_start_indexes = two_chains(&[Address::EMPTY], &[0; 3]);
        assert_eq!(sorted_count(two_start_indexes, &[[7; 16]; 1]), 1);
        assert_eq!(sorted_count(one_start_index, &[[7; 16]; 2]), 1);
        // Two step counts only.
        assert_eq!(sorted_count(three_start_indexes, &[[7; 16]; 3]), 2);
    }

    /// A key without an address, and keys without chains, give the empty address.
    #[test]
    fn breaking_a_chain_of_a_key_without_an_address_gets_the_empty_one() {
        let one_address = [Address::wots_c_hash(
            AddressPrefix {
                height: 250,
                index: 3,
            },
            0,
        )];
        let walk = two_chains(&one_address, &[0; 2]);
        assert_eq!(chain_address(walk, 1), one_address[0].with_chain_index(1));
        assert_eq!(chain_address(walk, 2), Address::EMPTY);
        let keys_without_chains = ChainWalk {
            chains_per_key: 0,
            ..walk
        };
        assert_eq!(chain_address(keys_without_chains, 1), Address::EMPTY);
    }

    /// A step count above the last step of a chain counts for every step there is.
    #[test]
    fn breaking_a_step_count_above_the_last_step_counts_for_every_step() {
        assert_eq!(chains_walking_at_each_step(&[16, 255]), [2; MAX_STEPS]);
    }
}
