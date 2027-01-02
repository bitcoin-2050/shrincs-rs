// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! What a signature is made of, on the SHA-2 instructions of 64-bit ARM processors, a whole construction at a time:
//! the public key of a one-time key, its values up to the signed ones, the leaves and the nodes of a tree, a climb
//! to a root, the search of a grinding counter.
//!
//! `sha256_arm_lanes.rs` compresses the blocks that it is given; here nothing is written as bytes between two
//! hashes (`arm_hashes.rs`). The generic code does the same work on every other engine, and the tests of this file
//! compare both.
//!
//! No `unsafe` here: the functions are marked `#[target_feature]`, and [`run`] is called from
//! `sha256_arm_lanes.rs`, once the processor has said that it has the instructions.
//!
//! The loops go by index, and a list of references is read through a small function: the tools of the machine-checked
//! proofs read neither iterators nor such a list inside a loop.

#![expect(
    clippy::indexing_slicing,
    reason = "every index is a constant, a lane, or the place of a chain, below the number of chains"
)]

use crate::address::Address;
use crate::arm_hashes::{Group, Head, LANES, Start, blocks_of_values};
use crate::arm_vectors::{
    Halves, Words, high_halves, last_three_halves, load_value, load_words, low_halves_raised,
    ordered, repeated, shifted_right, store_value, sum, sum_of_digits, whole_chunks, zero,
};
use crate::engine::{Block, HashValue};
use crate::params::{HASH_SIZE_BYTES, SPHX_FORS_COUNT, WOTS_TW_CHAIN_COUNT};
use crate::sha256_portable::Sha256State;
use crate::whole_constructions::{
    Climb, Construction, FORS_TREE_VALUES, ForsKeyFromSignature, Grind, KeyAddresses,
    KeyFromSignature, LeavesOfFors, Parents, PublicKeys, SignatureValues,
};
use crate::whole_work::{Blocks, Work};

/// The most chains of a key.
const MAX_CHAINS: usize = WOTS_TW_CHAIN_COUNT;
/// The same in groups of four, the last one not full.
const MAX_CHAIN_GROUPS: usize = MAX_CHAINS.div_ceil(LANES);
/// Values in a chain, from its secret to its end.
const CHAIN_LENGTH: usize = 16;
/// Steps from the secret of a chain to its end.
const LAST_INDEX: u8 = 15;
const _: () = assert!(LAST_INDEX as usize + 1 == CHAIN_LENGTH);
/// The same length, for the steps that go into an address.
const STEPS_LOOKED_AT: u32 = 16;
const _: () = assert!(STEPS_LOOKED_AT as usize == CHAIN_LENGTH);
/// An index moved into the high half of a word, where the end of an address stands.
const HIGH_HALF: u32 = 16;
/// Groups that do the same work before any does the next, when each work waits for the one before.
const GROUPS_TOGETHER: usize = 4;
/// The counters of `H_grind`, of 16 bits.
const COUNTER_COUNT: u32 = 1 << u16::BITS;
/// Indexes or counters hashed at once: one for each lane.
const INDEXES_TOGETHER: u32 = 4;
const _: () = assert!(INDEXES_TOGETHER as usize == LANES);

/// Does `work`, from the state that has absorbed `pk_seed`. Returns the compressions run.
#[target_feature(enable = "sha2")]
pub(crate) fn run(start_state: &Sha256State, work: Work<'_>) -> usize {
    let start = Start::load(start_state);
    match work {
        Work::Blocks(work) => work.run(start),
        Work::Construction(Construction::PublicKeys(work)) => work.run(start),
        Work::Construction(Construction::SignatureValues(work)) => work.run(start),
        Work::Construction(Construction::KeyFromSignature(work)) => work.run(start),
        Work::Construction(Construction::Grind(work)) => work.run(start),
        Work::Construction(Construction::LeavesOfFors(work)) => work.run(start),
        Work::Construction(Construction::Parents(work)) => work.run(start),
        Work::Construction(Construction::ForsKeyFromSignature(work)) => work.run(start),
        Work::Construction(Construction::Climb(work)) => work.run(start),
    }
}

impl Blocks<'_> {
    #[target_feature(enable = "sha2")]
    fn run(self, start: Start) -> usize {
        hash_all_blocks(start, self.blocks, self.outputs);
        self.blocks.len()
    }
}

#[target_feature(enable = "sha2")]
#[inline]
fn hash_all_blocks(start: Start, blocks: &[Block], outputs: &mut [HashValue]) {
    let (block_groups, last_blocks) = blocks.as_chunks::<LANES>();
    let (output_groups, last_outputs) = outputs.as_chunks_mut::<LANES>();
    let mut group = 0;
    while group < block_groups.len() {
        hash_blocks(start, block_groups[group], &mut output_groups[group]);
        group += 1;
    }
    hash_last_blocks(start, last_blocks, last_outputs);
}

/// The blocks that do not fill a group.
#[target_feature(enable = "sha2")]
#[inline]
fn hash_last_blocks(start: Start, blocks: &[Block], outputs: &mut [HashValue]) {
    match blocks.len() {
        1 => hash_blocks(start, [blocks[0]], outputs),
        2 => hash_blocks(start, [blocks[0], blocks[1]], outputs),
        3 => hash_blocks(start, [blocks[0], blocks[1], blocks[2]], outputs),
        _ => {}
    }
}

#[target_feature(enable = "sha2")]
#[inline]
fn hash_blocks<const COUNT: usize>(
    start: Start,
    blocks: [Block; COUNT],
    outputs: &mut [HashValue],
) {
    let mut words = [[zero(); 4]; COUNT];
    let mut lane = 0;
    while lane < COUNT {
        words[lane] = load_block(&blocks[lane]);
        lane += 1;
    }
    store_values(&start.hash_whole_blocks(words), 0, outputs);
}

/// The four quarters of a block.
#[target_feature(enable = "sha2")]
#[inline]
fn load_block(block: &Block) -> [Words; 4] {
    let quarters = whole_chunks::<u8, HASH_SIZE_BYTES>(block);
    [
        load_value(&quarters[0]),
        load_value(&quarters[1]),
        load_value(&quarters[2]),
        load_value(&quarters[3]),
    ]
}

impl PublicKeys<'_> {
    #[target_feature(enable = "sha2")]
    fn run(self, start: Start) -> usize {
        let chain_count = self.chain_count.min(MAX_CHAINS);
        let key_count = self.keys.len().min(LANES);
        let mut tips = [[zero(); MAX_CHAINS]; LANES];
        let mut number = 0;
        while number < key_count {
            let key_tips = &mut tips[number][..chain_count];
            chain_ends(start, self.secret_seed, &self.keys[number], key_tips);
            number += 1;
        }
        let mut outputs = [zero(); LANES];
        if self.keys.len() == LANES {
            let addresses = [
                &self.keys[0].public_key,
                &self.keys[1].public_key,
                &self.keys[2].public_key,
                &self.keys[3].public_key,
            ];
            let lists = [
                &tips[0][..chain_count],
                &tips[1][..chain_count],
                &tips[2][..chain_count],
                &tips[3][..chain_count],
            ];
            outputs = start.compress_values(addresses, lists);
        } else {
            let mut key = 0;
            while key < key_count {
                let list = &tips[key][..chain_count];
                let [output] = start.compress_values([&self.keys[key].public_key], [list]);
                outputs[key] = output;
                key += 1;
            }
        }
        store_values(&outputs, 0, self.outputs);
        key_count * (chain_count * CHAIN_LENGTH + blocks_of_values(chain_count))
    }
}

/// The end of every chain of `key`, from the secrets.
#[target_feature(enable = "sha2")]
#[inline]
fn chain_ends(start: Start, secret_seed: &HashValue, key: &KeyAddresses, values: &mut [Words]) {
    secrets(start, secret_seed, &key.secrets, values);
    let whole_chains = Walk {
        address: &key.chains,
        starts: &[0; MAX_CHAINS],
        step_counts: &[LAST_INDEX; MAX_CHAINS],
    };
    whole_chains.run(start, values);
}

#[target_feature(enable = "sha2")]
#[inline]
fn load_values(values: &[HashValue], loaded: &mut [Words]) {
    let count = loaded.len().min(values.len());
    let mut place = 0;
    while place < count {
        loaded[place] = load_value(&values[place]);
        place += 1;
    }
}

/// Stores what was loaded from `first` on, as far as there are places.
#[target_feature(enable = "sha2")]
#[inline]
fn store_values(loaded: &[Words], first: usize, values: &mut [HashValue]) {
    let count = loaded.len().min(values.len() - first);
    let mut place = 0;
    while place < count {
        values[first + place] = store_value(loaded[place]);
        place += 1;
    }
}

impl SignatureValues<'_> {
    #[target_feature(enable = "sha2")]
    fn run(self, start: Start) -> usize {
        let chain_count = self.values.len().min(self.indexes.len()).min(MAX_CHAINS);
        let mut chain_values = [zero(); MAX_CHAINS];
        let chain_values = &mut chain_values[..chain_count];
        secrets(start, self.secret_seed, &self.key.secrets, chain_values);
        let up_to_the_indexes = Walk {
            address: &self.key.chains,
            starts: &[0; MAX_CHAINS],
            step_counts: self.indexes,
        };
        let steps = up_to_the_indexes.run(start, chain_values);
        store_values(chain_values, 0, self.values);
        chain_count + steps
    }
}

impl KeyFromSignature<'_> {
    #[target_feature(enable = "sha2")]
    fn run(self, start: Start) -> usize {
        let chain_count = self.values.len().min(self.indexes.len()).min(MAX_CHAINS);
        let mut chain_values = [zero(); MAX_CHAINS];
        let chain_values = &mut chain_values[..chain_count];
        load_values(self.values, chain_values);
        let from_the_indexes = Walk {
            address: self.chains,
            starts: self.indexes,
            step_counts: &steps_to_the_ends(self.indexes),
        };
        let steps = from_the_indexes.run(start, chain_values);
        let [public_key] = start.compress_values([self.public_key], [chain_values]);
        *self.output = store_value(public_key);
        steps + blocks_of_values(chain_count)
    }
}

/// For each chain, the steps from its index to its end.
#[inline]
fn steps_to_the_ends(indexes: &[u8]) -> [u8; MAX_CHAINS] {
    let mut step_counts = [0; MAX_CHAINS];
    let chain_count = indexes.len().min(MAX_CHAINS);
    let mut chain = 0;
    while chain < chain_count {
        step_counts[chain] = LAST_INDEX.saturating_sub(indexes[chain]);
        chain += 1;
    }
    step_counts
}

/// The first value of every chain of a key.
#[target_feature(enable = "sha2")]
#[inline]
fn secrets(start: Start, secret_seed: &HashValue, address: &Address, values: &mut [Words]) {
    let head = start.head(address);
    let seed = load_value(secret_seed);
    let mut first = 0;
    let mut first_chain = 0;
    while first < values.len() {
        let word_4 = low_halves_raised(four_from(first_chain));
        let group = Group::new(&head, word_4);
        let hashed = head.hash_four_values(&group, zero(), [seed; LANES]);
        write_group(&hashed, first, values);
        first += LANES;
        first_chain += INDEXES_TOGETHER;
    }
}

/// Writes the four values of a group from `first` on, as far as there are places.
#[target_feature(enable = "sha2")]
#[inline]
fn write_group(group: &[Words; LANES], first: usize, values: &mut [Words]) {
    let count = LANES.min(values.len() - first);
    let mut lane = 0;
    while lane < count {
        values[first + lane] = group[lane];
        lane += 1;
    }
}

/// Which chains of a key walk: each from its start, for its number of steps.
struct Walk<'walk> {
    address: &'walk Address,
    starts: &'walk [u8],
    step_counts: &'walk [u8],
}

/// The chains of a walk, those that make the most steps first: the ones that still walk are always the first.
struct SortedChains {
    values: [[Words; LANES]; MAX_CHAIN_GROUPS],
    /// The word 4 of the address of each chain, which holds its number.
    words_4: [[u32; LANES]; MAX_CHAIN_GROUPS],
    /// Its first hash index, in the high half of a word.
    first_index_words: [[u32; LANES]; MAX_CHAIN_GROUPS],
    /// Where each chain went.
    places: [u8; MAX_CHAINS],
}

impl Walk<'_> {
    /// Walks `values`, the first ones of the chains, and leaves in their places what they reach. All the chains take
    /// their step `r` before any takes its step `r + 1`: the hashes side by side never wait for each other. Returns
    /// the steps made.
    #[target_feature(enable = "sha2")]
    #[inline]
    fn run(self, start: Start, values: &mut [Words]) -> usize {
        let Walk {
            address,
            starts,
            step_counts,
        } = self;
        let head = start.head(address);
        let walking = chains_walking(step_counts, values.len());
        let mut chains = SortedChains::new(&walking, values, starts, step_counts);
        let mut groups = [Group::new(&head, load_words(chains.words_4[0])); MAX_CHAIN_GROUPS];
        let mut index_words = [load_words(chains.first_index_words[0]); MAX_CHAIN_GROUPS];
        let full_group_count = usize::from(walking[1]) / LANES;
        let mut number = 1;
        while number < full_group_count {
            groups[number] = Group::new(&head, load_words(chains.words_4[number]));
            index_words[number] = load_words(chains.first_index_words[number]);
            number += 1;
        }
        let mut steps_made = 0;
        let mut step = 0;
        while step < STEPS_LOOKED_AT {
            let walking_count = usize::from(walking[step as usize + 1]);
            steps_made += walking_count;
            let whole_groups = walking_count / LANES;
            let mut walking_group = 0;
            while walking_group < whole_groups {
                let group_values = &mut chains.values[walking_group];
                *group_values = head.hash_four_values(
                    &groups[walking_group],
                    index_words[walking_group],
                    *group_values,
                );
                index_words[walking_group] =
                    sum(index_words[walking_group], repeated(1 << HIGH_HALF));
                walking_group += 1;
            }
            if !walking_count.is_multiple_of(LANES) {
                chains.step_last_group(&head, step, whole_groups, walking_count % LANES);
            }
            step += 1;
        }
        chains.back_in_order(values);
        steps_made
    }
}

/// For each number of steps, how many of the first `chain_count` chains make at least that many.
fn chains_walking(step_counts: &[u8], chain_count: usize) -> [u8; CHAIN_LENGTH + 1] {
    let mut walking = [0; CHAIN_LENGTH + 1];
    let chain_count = chain_count.min(step_counts.len());
    let mut chain = 0;
    while chain < chain_count {
        walking[usize::from(step_counts[chain]) % CHAIN_LENGTH] += 1;
        chain += 1;
    }
    let mut steps = CHAIN_LENGTH;
    while steps > 0 {
        steps -= 1;
        walking[steps] += walking[steps + 1];
    }
    walking
}

impl SortedChains {
    #[target_feature(enable = "sha2")]
    #[inline]
    fn new(
        walking: &[u8; CHAIN_LENGTH + 1],
        values: &[Words],
        starts: &[u8],
        step_counts: &[u8],
    ) -> SortedChains {
        let mut chains = SortedChains {
            values: [[zero(); LANES]; MAX_CHAIN_GROUPS],
            words_4: [[0; LANES]; MAX_CHAIN_GROUPS],
            first_index_words: [[0; LANES]; MAX_CHAIN_GROUPS],
            places: [0; MAX_CHAINS],
        };
        // The chains of `steps` steps begin after all those that make more.
        let mut next_places = *walking;
        let chain_count = values.len().min(starts.len()).min(step_counts.len());
        let mut chain_word = 0;
        let mut chain = 0;
        while chain < chain_count {
            let more_steps = usize::from(step_counts[chain]) % CHAIN_LENGTH + 1;
            let place = next_places[more_steps];
            let (group, lane) = (usize::from(place) / LANES, usize::from(place) % LANES);
            chains.values[group][lane] = values[chain];
            chains.words_4[group][lane] = chain_word;
            chains.first_index_words[group][lane] = u32::from(starts[chain]) << HIGH_HALF;
            chains.places[chain] = place;
            next_places[more_steps] = place + 1;
            chain_word += 1 << HIGH_HALF;
            chain += 1;
        }
        chains
    }

    /// One step of the first chains of a group that no longer walk all four.
    #[target_feature(enable = "sha2")]
    #[inline]
    fn step_last_group(&mut self, head: &Head, step: u32, group: usize, count: usize) {
        let [first, second, third, fourth] = self.values[group];
        let end_of_first = self.end_of_address(group, 0, step);
        self.values[group] = match count {
            1 => {
                let [first] = head.hash_values([end_of_first], [first]);
                [first, second, third, fourth]
            }
            2 => {
                let ends = [end_of_first, self.end_of_address(group, 1, step)];
                let [first, second] = head.hash_values(ends, [first, second]);
                [first, second, third, fourth]
            }
            _ => {
                let ends = [
                    end_of_first,
                    self.end_of_address(group, 1, step),
                    self.end_of_address(group, 2, step),
                ];
                let [first, second, third] = head.hash_values(ends, [first, second, third]);
                [first, second, third, fourth]
            }
        };
    }

    /// How the address of a chain ends at its step `step`.
    #[target_feature(enable = "sha2")]
    #[inline]
    fn end_of_address(&self, group: usize, lane: usize, step: u32) -> Halves {
        let index_word = self.first_index_words[group][lane] + (step << HIGH_HALF);
        last_three_halves(self.words_4[group][lane], index_word)
    }

    /// The value of each chain, in the order of the chains.
    #[target_feature(enable = "sha2")]
    #[inline]
    fn back_in_order(&self, values: &mut [Words]) {
        let chain_count = values.len().min(MAX_CHAINS);
        let mut chain = 0;
        while chain < chain_count {
            let place = usize::from(self.places[chain]);
            values[chain] = self.values[place / LANES][place % LANES];
            chain += 1;
        }
    }
}

impl Grind<'_> {
    /// Tries the counters in order, four at a time. The counter is in the word 12 of the block: the rounds 0 to 11 are
    /// the same for all of them, and are done once.
    #[target_feature(enable = "sha2")]
    #[expect(clippy::cast_possible_truncation, reason = "a counter below 2**16")]
    fn run(self, start: Start) -> usize {
        let before_the_counter = start.before_round_12(load_block(self.block_of_counter_zero));
        let mut hash_count = 0;
        let mut first = 0;
        while first < COUNTER_COUNT {
            let counters = [first, first + 1, first + 2, first + 3];
            let hashes = start.hash_from_round_12(&before_the_counter, counters);
            hash_count += LANES;
            if let Some(lane) = first_lane_of_digit_sum(&hashes, self.digit_sum) {
                *self.found = Some((counters[lane] as u16, store_value(hashes[lane])));
                return hash_count;
            }
            first += INDEXES_TOGETHER;
        }
        hash_count
    }
}

/// The first of four hashes whose digits have the sum `digit_sum`.
#[target_feature(enable = "sha2")]
#[inline]
fn first_lane_of_digit_sum(hashes: &[Words; LANES], digit_sum: u32) -> Option<usize> {
    let mut lane = 0;
    while lane < LANES {
        if sum_of_digits(hashes[lane]) == digit_sum {
            return Some(lane);
        }
        lane += 1;
    }
    None
}

impl LeavesOfFors<'_> {
    #[target_feature(enable = "sha2")]
    fn run(self, start: Start) -> usize {
        let mut secrets = NumberedGroups::new(start.head(self.secrets), 0, self.first_index);
        let mut nodes = NumberedGroups::new(start.head(self.nodes), 0, self.first_index);
        let seed = load_value(self.secret_seed);
        let mut first = 0;
        while first < self.leaves.len() {
            // Every secret of the batch, then every leaf: a leaf waits for its secret, and for no other leaf.
            let mut values = [[seed; LANES]; GROUPS_TOGETHER];
            let mut group = 0;
            while group < GROUPS_TOGETHER {
                values[group] = secrets.hash_next_four(values[group]);
                group += 1;
            }
            let mut leaf_group = 0;
            while leaf_group < GROUPS_TOGETHER {
                values[leaf_group] = nodes.hash_next_four(values[leaf_group]);
                leaf_group += 1;
            }
            store_batch(&values, first, self.leaves);
            first += LANES * GROUPS_TOGETHER;
        }
        2 * self.leaves.len()
    }
}

/// Stores the values of a batch from `first` on, as far as there are leaves.
#[target_feature(enable = "sha2")]
#[inline]
fn store_batch(batch: &[[Words; LANES]; GROUPS_TOGETHER], first: usize, leaves: &mut [HashValue]) {
    let count = (LANES * GROUPS_TOGETHER).min(leaves.len() - first);
    let mut place = 0;
    while place < count {
        leaves[first + place] = store_value(batch[place / LANES][place % LANES]);
        place += 1;
    }
}

impl Parents<'_> {
    #[target_feature(enable = "sha2")]
    fn run(self, start: Start) -> usize {
        let head = start.head(self.nodes_address);
        let groups = NumberedGroups::new(head, self.height, self.first_index);
        let pairs = whole_chunks::<HashValue, 2>(self.children);
        groups.hash_all_pairs(pairs, self.outputs);
        self.outputs.len()
    }
}

/// Up to four pairs of children from `first` on, as the left ones and the right ones.
#[target_feature(enable = "sha2")]
#[inline]
fn load_pairs(pairs: &[[HashValue; 2]], first: usize) -> [[Words; LANES]; 2] {
    let [mut lefts, mut rights] = [[zero(); LANES]; 2];
    let count = LANES.min(pairs.len() - first);
    let mut lane = 0;
    while lane < count {
        lefts[lane] = load_value(&pairs[first + lane][0]);
        rights[lane] = load_value(&pairs[first + lane][1]);
        lane += 1;
    }
    [lefts, rights]
}

impl Climb<'_> {
    #[target_feature(enable = "sha2")]
    fn run(self, start: Start) -> usize {
        let head = start.head(self.nodes_address);
        let mut node = load_value(self.node);
        let mut height = 0;
        let mut level = 0;
        while level < self.path.len() {
            let pair = ordered(
                node,
                load_value(&self.path[level]),
                self.leaf_index >> height,
            );
            height += 1;
            [node] = head.hash_pairs([end_of_ancestor(height, self.leaf_index)], [pair]);
            level += 1;
        }
        *self.node = store_value(node);
        self.path.len()
    }
}

/// Trees that climb on plain vectors, four together. The two others go apart.
const TREES_IN_GROUPS: usize = SPHX_FORS_COUNT - 2;
const _: () = assert!(TREES_IN_GROUPS.is_multiple_of(LANES));

impl ForsKeyFromSignature<'_> {
    /// The trees climb together, one level at a time.
    #[target_feature(enable = "sha2")]
    fn run(self, start: Start) -> usize {
        let head = start.head(self.nodes_address);
        let trees = Trees {
            leaf_indexes: self.leaf_indexes,
            values: self.trees,
        };
        let mut nodes = [zero(); SPHX_FORS_COUNT];
        let mut tree = 0;
        while tree < SPHX_FORS_COUNT {
            nodes[tree] = load_value(&self.trees[tree][0]);
            tree += 1;
        }
        let mut height = 0;
        while usize::from(height) < FORS_TREE_VALUES {
            let mut first = 0;
            while first < TREES_IN_GROUPS {
                trees.climb_four(&head, height, &mut nodes, first);
                first += LANES;
            }
            trees.climb_last_two(&head, height, &mut nodes);
            height += 1;
        }
        let [public_key] = start.compress_values([self.roots_address], [&nodes]);
        *self.output = store_value(public_key);
        SPHX_FORS_COUNT * FORS_TREE_VALUES + blocks_of_values(SPHX_FORS_COUNT)
    }
}

/// What a FORS signature holds of each tree, and the index of its leaf.
#[derive(Clone, Copy)]
struct Trees<'work> {
    leaf_indexes: &'work [u32; SPHX_FORS_COUNT],
    values: &'work [[HashValue; FORS_TREE_VALUES]; SPHX_FORS_COUNT],
}

impl Trees<'_> {
    /// The node of `tree` below `height`, and its sibling, in the order that `H` takes them.
    #[target_feature(enable = "sha2")]
    #[inline]
    fn children(self, node: Words, tree: usize, height: u8) -> [Words; 2] {
        let sibling = load_value(&self.values[tree][usize::from(height)]);
        ordered(node, sibling, self.leaf_indexes[tree] >> (height - 1))
    }

    /// The same for the four trees from `first` on, as the left ones and the right ones.
    #[target_feature(enable = "sha2")]
    #[inline]
    fn children_of_four(
        self,
        nodes: [Words; LANES],
        first: usize,
        height: u8,
    ) -> [[Words; LANES]; 2] {
        let [mut lefts, mut rights] = [nodes; 2];
        let mut lane = 0;
        while lane < LANES {
            [lefts[lane], rights[lane]] = self.children(nodes[lane], first + lane, height);
            lane += 1;
        }
        [lefts, rights]
    }

    /// The nodes at `height` of the four trees from `first` on: their leaves at 0, from the secrets.
    #[target_feature(enable = "sha2")]
    #[inline]
    fn climb_four(
        self,
        head: &Head,
        height: u8,
        nodes: &mut [Words; SPHX_FORS_COUNT],
        first: usize,
    ) {
        let below = [
            nodes[first],
            nodes[first + 1],
            nodes[first + 2],
            nodes[first + 3],
        ];
        let leaf_indexes = load_words([
            self.leaf_indexes[first],
            self.leaf_indexes[first + 1],
            self.leaf_indexes[first + 2],
            self.leaf_indexes[first + 3],
        ]);
        let [words_4, index_words] =
            ends_of_four(u32::from(height), shifted_right(leaf_indexes, height));
        let group = Group::new(head, words_4);
        let hashed = if height == 0 {
            head.hash_four_values(&group, index_words, below)
        } else {
            head.hash_four_pairs(
                &group,
                index_words,
                self.children_of_four(below, first, height),
            )
        };
        nodes[first..first + LANES].copy_from_slice(&hashed);
    }

    #[target_feature(enable = "sha2")]
    #[inline]
    fn climb_last_two(self, head: &Head, height: u8, nodes: &mut [Words; SPHX_FORS_COUNT]) {
        let [first, second] = [TREES_IN_GROUPS, TREES_IN_GROUPS + 1];
        let ends = [
            end_of_ancestor(height, self.leaf_indexes[first]),
            end_of_ancestor(height, self.leaf_indexes[second]),
        ];
        let below = [nodes[first], nodes[second]];
        let hashed = if height == 0 {
            head.hash_values(ends, below)
        } else {
            let pairs = [
                self.children(below[0], first, height),
                self.children(below[1], second, height),
            ];
            head.hash_pairs(ends, pairs)
        };
        nodes[first..].copy_from_slice(&hashed);
    }
}

/// Four nodes at a time, by consecutive indexes, under one head and at one height.
#[derive(Clone, Copy)]
struct NumberedGroups {
    head: Head,
    group: Group,
    height: u32,
    /// The first index of the next four nodes.
    next_index: u32,
    /// The high half of the indexes that `group` is for, which changes once in 65,536; `None` when the four of the
    /// group are on both sides of a change.
    high_half: Option<u32>,
}

impl NumberedGroups {
    #[target_feature(enable = "sha2")]
    #[inline]
    fn new(head: Head, height: u32, first_index: u32) -> NumberedGroups {
        let [words_4, _] = ends_of_four(height, four_from(first_index));
        NumberedGroups {
            head,
            group: Group::new(&head, words_4),
            height,
            next_index: first_index,
            high_half: common_high_half(first_index),
        }
    }

    /// Makes the group that of the next four nodes. Returns their index words.
    #[target_feature(enable = "sha2")]
    #[inline]
    fn next_four(&mut self) -> Words {
        let first_index = self.next_index;
        self.next_index = first_index.wrapping_add(INDEXES_TOGETHER);
        let [words_4, index_words] = ends_of_four(self.height, four_from(first_index));
        let high_half = common_high_half(first_index);
        if high_half.is_none() || high_half != self.high_half {
            self.group = Group::new(&self.head, words_4);
            self.high_half = high_half;
        }
        index_words
    }

    /// `H` on pairs, for the next nodes.
    #[target_feature(enable = "sha2")]
    #[inline]
    fn hash_all_pairs(mut self, pairs: &[[HashValue; 2]], outputs: &mut [HashValue]) {
        let pair_count = pairs.len().min(outputs.len());
        let mut first = 0;
        while first < pair_count {
            let index_words = self.next_four();
            let children = load_pairs(pairs, first);
            let hashed = self
                .head
                .hash_four_pairs(&self.group, index_words, children);
            store_values(&hashed, first, outputs);
            first += LANES;
        }
    }

    /// `F` or `PRF` on four values, for the next nodes.
    #[target_feature(enable = "sha2")]
    #[inline]
    fn hash_next_four(&mut self, values: [Words; LANES]) -> [Words; LANES] {
        let index_words = self.next_four();
        self.head.hash_four_values(&self.group, index_words, values)
    }
}

/// The high half of the four indexes from `first_index` on, when they have the same.
fn common_high_half(first_index: u32) -> Option<u32> {
    let last_index = first_index.wrapping_add(3);
    let high_half = first_index >> HIGH_HALF;
    (last_index >> HIGH_HALF == high_half).then_some(high_half)
}

/// Four consecutive indexes.
#[target_feature(enable = "sha2")]
#[inline]
fn four_from(first_index: u32) -> Words {
    sum(repeated(first_index), load_words([0, 1, 2, 3]))
}

/// How the addresses of four nodes at `height` end: their words 4, then their index words, where the low half of
/// each index is in the high half.
#[target_feature(enable = "sha2")]
#[inline]
fn ends_of_four(height: u32, indexes: Words) -> [Words; 2] {
    [
        sum(repeated(height << HIGH_HALF), high_halves(indexes)),
        low_halves_raised(indexes),
    ]
}

/// The same for the ancestor at `height` of one leaf.
#[target_feature(enable = "sha2")]
#[inline]
fn end_of_ancestor(height: u8, leaf_index: u32) -> Halves {
    let index = leaf_index >> height;
    let word_4 = (u32::from(height) << HIGH_HALF) + (index >> HIGH_HALF);
    last_three_halves(word_4, index << HIGH_HALF)
}
