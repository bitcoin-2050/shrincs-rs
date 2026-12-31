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

#![expect(
    clippy::indexing_slicing,
    reason = "every index is a constant, a lane, or the place of a chain, below the number of chains"
)]

use crate::address::Address;
use crate::arm_hashes::{Group, Head, LANES, Start, blocks_of_values};
use crate::arm_vectors::{
    Halves, Words, high_halves, last_three_halves, load_value, load_words, low_halves_raised,
    ordered, repeated, shifted_right, store_value, sum, sum_of_digits, zero,
};
use crate::engine::{Block, HashValue};
use crate::params::{HASH_SIZE_BYTES, SPHX_FORS_COUNT, WOTS_TW_CHAIN_COUNT};
use crate::sha256_portable::Sha256State;
use crate::whole_constructions::{
    Climb, Construction, FORS_TREE_VALUES, ForsKeyFromSignature, Grind, KeyFromSignature,
    LeavesOfFors, Parents, PublicKeys, SignatureValues,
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
/// An index moved into the high half of a word, where the end of an address stands.
const HIGH_HALF: u32 = 16;
/// Groups that do the same work before any does the next, when each work waits for the one before.
const GROUPS_TOGETHER: usize = 4;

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
        let block_groups = self
            .blocks
            .chunks(LANES)
            .zip(self.outputs.chunks_mut(LANES));
        for (blocks, outputs) in block_groups {
            match *blocks {
                [first] => hash_blocks(start, [first], outputs),
                [first, second] => hash_blocks(start, [first, second], outputs),
                [first, second, third] => hash_blocks(start, [first, second, third], outputs),
                [first, second, third, fourth] => {
                    hash_blocks(start, [first, second, third, fourth], outputs);
                }
                _ => {}
            }
        }
        self.blocks.len()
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
    for (block_words, block) in words.iter_mut().zip(&blocks) {
        let (quarters, _) = block.as_chunks::<HASH_SIZE_BYTES>();
        for (place, quarter) in block_words.iter_mut().zip(quarters) {
            *place = load_value(quarter);
        }
    }
    for (output, hash) in outputs.iter_mut().zip(start.hash_whole_blocks(words)) {
        *output = store_value(hash);
    }
}

impl PublicKeys<'_> {
    #[target_feature(enable = "sha2")]
    fn run(self, start: Start) -> usize {
        let chain_count = self.chain_count.min(MAX_CHAINS);
        let mut tips = [[zero(); MAX_CHAINS]; LANES];
        for (key, key_tips) in self.keys.iter().zip(&mut tips) {
            let (key_tips, _) = key_tips.split_at_mut(chain_count);
            secrets(start, self.secret_seed, &key.secrets, key_tips);
            let whole_chains = Walk {
                address: &key.chains,
                starts: &[0; MAX_CHAINS],
                step_counts: &[LAST_INDEX; MAX_CHAINS],
            };
            whole_chains.run(start, key_tips);
        }
        let lists = tips
            .each_ref()
            .map(|key_tips| key_tips.split_at(chain_count).0);
        let mut outputs = [zero(); LANES];
        if let [first, second, third, fourth] = self.keys {
            let addresses = [
                &first.public_key,
                &second.public_key,
                &third.public_key,
                &fourth.public_key,
            ];
            outputs = start.compress_values(addresses, lists);
        } else {
            for ((key, list), output) in self.keys.iter().zip(lists).zip(&mut outputs) {
                [*output] = start.compress_values([&key.public_key], [list]);
            }
        }
        for (public_key, output) in self.outputs.iter_mut().zip(outputs) {
            *public_key = store_value(output);
        }
        let key_count = self.keys.len().min(LANES);
        key_count * (chain_count * CHAIN_LENGTH + blocks_of_values(chain_count))
    }
}

impl SignatureValues<'_> {
    #[target_feature(enable = "sha2")]
    fn run(self, start: Start) -> usize {
        let chain_count = self.values.len().min(self.indexes.len()).min(MAX_CHAINS);
        let mut chain_values = [zero(); MAX_CHAINS];
        let (chain_values, _) = chain_values.split_at_mut(chain_count);
        secrets(start, self.secret_seed, &self.key.secrets, chain_values);
        let up_to_the_indexes = Walk {
            address: &self.key.chains,
            starts: &[0; MAX_CHAINS],
            step_counts: self.indexes,
        };
        let steps = up_to_the_indexes.run(start, chain_values);
        for (value, output) in self.values.iter_mut().zip(chain_values) {
            *value = store_value(*output);
        }
        chain_count + steps
    }
}

impl KeyFromSignature<'_> {
    #[target_feature(enable = "sha2")]
    fn run(self, start: Start) -> usize {
        let chain_count = self.values.len().min(self.indexes.len()).min(MAX_CHAINS);
        let mut chain_values = [zero(); MAX_CHAINS];
        let (chain_values, _) = chain_values.split_at_mut(chain_count);
        for (loaded, value) in chain_values.iter_mut().zip(self.values) {
            *loaded = load_value(value);
        }
        let mut step_counts = [0; MAX_CHAINS];
        for (steps, index) in step_counts.iter_mut().zip(self.indexes) {
            *steps = LAST_INDEX.saturating_sub(*index);
        }
        let from_the_indexes = Walk {
            address: self.chains,
            starts: self.indexes,
            step_counts: &step_counts,
        };
        let steps = from_the_indexes.run(start, chain_values);
        let [public_key] = start.compress_values([self.public_key], [chain_values]);
        *self.output = store_value(public_key);
        steps + blocks_of_values(chain_count)
    }
}

/// The first value of every chain of a key.
#[target_feature(enable = "sha2")]
#[inline]
fn secrets(start: Start, secret_seed: &HashValue, address: &Address, values: &mut [Words]) {
    let head = start.head(address);
    let seed = load_value(secret_seed);
    for (group_values, first_chain) in values.chunks_mut(LANES).zip((0_u32..).step_by(LANES)) {
        let word_4 = low_halves_raised(four_from(first_chain));
        let group = Group::new(&head, word_4);
        let hashed = head.hash_four_values(&group, zero(), [seed; LANES]);
        for (value, output) in group_values.iter_mut().zip(hashed) {
            *value = output;
        }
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
    fn run(&self, start: Start, values: &mut [Words]) -> usize {
        let head = start.head(self.address);
        let walking = self.chains_walking(values.len());
        let mut chains = self.sorted(&walking, values);
        let mut groups = [Group::new(&head, load_words(chains.words_4[0])); MAX_CHAIN_GROUPS];
        let mut index_words = [load_words(chains.first_index_words[0]); MAX_CHAIN_GROUPS];
        let full_group_count = usize::from(walking[1]) / LANES;
        for number in 1..full_group_count {
            groups[number] = Group::new(&head, load_words(chains.words_4[number]));
            index_words[number] = load_words(chains.first_index_words[number]);
        }
        let mut steps_made = 0;
        for (walking_count, step) in walking.iter().skip(1).zip(0_u32..) {
            let walking_count = usize::from(*walking_count);
            steps_made += walking_count;
            let whole_groups = walking_count / LANES;
            for number in 0..whole_groups {
                let group_values = &mut chains.values[number];
                *group_values =
                    head.hash_four_values(&groups[number], index_words[number], *group_values);
                index_words[number] = sum(index_words[number], repeated(1 << HIGH_HALF));
            }
            if !walking_count.is_multiple_of(LANES) {
                chains.step_last_group(&head, step, whole_groups, walking_count % LANES);
            }
        }
        for (value, place) in values.iter_mut().zip(chains.places) {
            let place = usize::from(place);
            *value = chains.values[place / LANES][place % LANES];
        }
        steps_made
    }

    /// For each number of steps, how many of the first `chain_count` chains make at least that many.
    fn chains_walking(&self, chain_count: usize) -> [u8; CHAIN_LENGTH + 1] {
        let mut walking = [0; CHAIN_LENGTH + 1];
        for steps in self.step_counts.iter().take(chain_count) {
            walking[usize::from(*steps) % CHAIN_LENGTH] += 1;
        }
        for steps in (0..CHAIN_LENGTH).rev() {
            walking[steps] += walking[steps + 1];
        }
        walking
    }

    #[target_feature(enable = "sha2")]
    #[inline]
    fn sorted(&self, walking: &[u8; CHAIN_LENGTH + 1], values: &[Words]) -> SortedChains {
        let mut chains = SortedChains {
            values: [[zero(); LANES]; MAX_CHAIN_GROUPS],
            words_4: [[0; LANES]; MAX_CHAIN_GROUPS],
            first_index_words: [[0; LANES]; MAX_CHAIN_GROUPS],
            places: [0; MAX_CHAINS],
        };
        // The chains of `steps` steps begin after all those that make more.
        let mut next_places = *walking;
        for (((value, chain), chain_start), steps) in values
            .iter()
            .zip(0_u32..)
            .zip(self.starts)
            .zip(self.step_counts)
        {
            let next_place = &mut next_places[usize::from(*steps) % CHAIN_LENGTH + 1];
            let (group, lane) = (
                usize::from(*next_place) / LANES,
                usize::from(*next_place) % LANES,
            );
            chains.values[group][lane] = *value;
            chains.words_4[group][lane] = chain << HIGH_HALF;
            chains.first_index_words[group][lane] = u32::from(*chain_start) << HIGH_HALF;
            chains.places[chain as usize] = *next_place;
            *next_place += 1;
        }
        chains
    }
}

impl SortedChains {
    /// One step of the first chains of a group that no longer walk all four.
    #[target_feature(enable = "sha2")]
    #[inline]
    fn step_last_group(&mut self, head: &Head, step: u32, group: usize, count: usize) {
        let words_4 = self.words_4[group];
        let index_words = self.first_index_words[group].map(|word| word + (step << HIGH_HALF));
        let end = |lane: usize| last_three_halves(words_4[lane], index_words[lane]);
        let [first, second, third, _] = &mut self.values[group];
        match count {
            1 => [*first] = head.hash_values([end(0)], [*first]),
            2 => [*first, *second] = head.hash_values([end(0), end(1)], [*first, *second]),
            _ => {
                let values = [*first, *second, *third];
                [*first, *second, *third] = head.hash_values([end(0), end(1), end(2)], values);
            }
        }
    }
}

impl Grind<'_> {
    /// Tries the counters in order, four at a time. The counter is in the word 12 of the block: the rounds 0 to 11 are
    /// the same for all of them, and are done once.
    #[target_feature(enable = "sha2")]
    #[expect(clippy::cast_possible_truncation, reason = "a counter below 2**16")]
    fn run(self, start: Start) -> usize {
        let (quarters, _) = self.block_of_counter_zero.as_chunks::<HASH_SIZE_BYTES>();
        let before_the_counter = start.before_round_12([
            load_value(&quarters[0]),
            load_value(&quarters[1]),
            load_value(&quarters[2]),
            load_value(&quarters[3]),
        ]);
        let mut hash_count = 0;
        for first in (0..=u32::from(u16::MAX)).step_by(LANES) {
            let counters = [first, first + 1, first + 2, first + 3];
            let hashes = start.hash_from_round_12(&before_the_counter, counters);
            hash_count += LANES;
            for (hash, counter) in hashes.into_iter().zip(counters) {
                if sum_of_digits(hash) == self.digit_sum {
                    *self.found = Some((counter as u16, store_value(hash)));
                    return hash_count;
                }
            }
        }
        hash_count
    }
}

impl LeavesOfFors<'_> {
    #[target_feature(enable = "sha2")]
    fn run(self, start: Start) -> usize {
        let mut secrets = NumberedGroups::new(start.head(self.secrets), 0, self.first_index);
        let mut nodes = NumberedGroups::new(start.head(self.nodes), 0, self.first_index);
        let seed = load_value(self.secret_seed);
        let batches = self.leaves.chunks_mut(LANES * GROUPS_TOGETHER);
        for (batch, first_index) in
            batches.zip((self.first_index..).step_by(LANES * GROUPS_TOGETHER))
        {
            // Every secret of the batch, then every leaf: a leaf waits for its secret, and for no other leaf.
            let mut values = [[seed; LANES]; GROUPS_TOGETHER];
            for groups in [&mut secrets, &mut nodes] {
                for (four, index) in values.iter_mut().zip((first_index..).step_by(LANES)) {
                    let index_words = groups.move_to(index);
                    *four = groups
                        .head
                        .hash_four_values(&groups.group, index_words, *four);
                }
            }
            for (leaf, value) in batch.iter_mut().zip(values.as_flattened()) {
                *leaf = store_value(*value);
            }
        }
        2 * self.leaves.len()
    }
}

impl Parents<'_> {
    #[target_feature(enable = "sha2")]
    fn run(self, start: Start) -> usize {
        let head = start.head(self.nodes_address);
        let mut groups = NumberedGroups::new(head, self.height, self.first_index);
        let (pairs, _) = self.children.as_chunks::<2>();
        let batches = pairs.chunks(LANES).zip(self.outputs.chunks_mut(LANES));
        for ((batch_pairs, parents), first_index) in
            batches.zip((self.first_index..).step_by(LANES))
        {
            let [mut lefts, mut rights] = [[zero(); LANES]; 2];
            for ((left_place, right_place), [left, right]) in
                lefts.iter_mut().zip(&mut rights).zip(batch_pairs)
            {
                *left_place = load_value(left);
                *right_place = load_value(right);
            }
            let index_words = groups.move_to(first_index);
            let hashed = groups
                .head
                .hash_four_pairs(&groups.group, index_words, [lefts, rights]);
            for (parent, value) in parents.iter_mut().zip(hashed) {
                *parent = store_value(value);
            }
        }
        self.outputs.len()
    }
}

impl Climb<'_> {
    #[target_feature(enable = "sha2")]
    fn run(self, start: Start) -> usize {
        let head = start.head(self.nodes_address);
        let mut node = load_value(self.node);
        for (sibling, height) in self.path.iter().zip(1_u8..) {
            let pair = ordered(node, load_value(sibling), self.leaf_index >> (height - 1));
            [node] = head.hash_pairs([end_of_ancestor(height, self.leaf_index)], [pair]);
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
        let mut nodes = [zero(); SPHX_FORS_COUNT];
        for (node, [secret, ..]) in nodes.iter_mut().zip(self.trees) {
            *node = load_value(secret);
        }
        for (height, _) in (0_u8..).zip(0..FORS_TREE_VALUES) {
            for first in (0..TREES_IN_GROUPS).step_by(LANES) {
                self.climb_four(&head, height, &mut nodes, first);
            }
            self.climb_last_two(&head, height, &mut nodes);
        }
        let [public_key] = start.compress_values([self.roots_address], [&nodes]);
        *self.output = store_value(public_key);
        SPHX_FORS_COUNT * FORS_TREE_VALUES + blocks_of_values(SPHX_FORS_COUNT)
    }

    /// The node of `tree` below `height`, and its sibling, in the order that `H` takes them.
    #[target_feature(enable = "sha2")]
    #[inline]
    fn children(&self, node: Words, tree: usize, height: u8) -> [Words; 2] {
        let sibling = load_value(&self.trees[tree][usize::from(height)]);
        ordered(node, sibling, self.leaf_indexes[tree] >> (height - 1))
    }

    /// The nodes at `height` of the four trees from `first` on: their leaves at 0, from the secrets.
    #[target_feature(enable = "sha2")]
    #[inline]
    fn climb_four(
        &self,
        head: &Head,
        height: u8,
        nodes: &mut [Words; SPHX_FORS_COUNT],
        first: usize,
    ) {
        let trees = [first, first + 1, first + 2, first + 3];
        let below = trees.map(|tree| nodes[tree]);
        let leaf_indexes = load_words(trees.map(|tree| self.leaf_indexes[tree]));
        let [words_4, index_words] =
            ends_of_four(u32::from(height), shifted_right(leaf_indexes, height));
        let group = Group::new(head, words_4);
        let hashed = if height == 0 {
            head.hash_four_values(&group, index_words, below)
        } else {
            let [mut lefts, mut rights] = [below; 2];
            for (lane, tree) in trees.into_iter().enumerate() {
                [lefts[lane], rights[lane]] = self.children(below[lane], tree, height);
            }
            head.hash_four_pairs(&group, index_words, [lefts, rights])
        };
        for (tree, node) in trees.into_iter().zip(hashed) {
            nodes[tree] = node;
        }
    }

    #[target_feature(enable = "sha2")]
    #[inline]
    fn climb_last_two(&self, head: &Head, height: u8, nodes: &mut [Words; SPHX_FORS_COUNT]) {
        let [first, second] = [TREES_IN_GROUPS, TREES_IN_GROUPS + 1];
        let ends = [
            end_of_ancestor(height, self.leaf_indexes[first]),
            end_of_ancestor(height, self.leaf_indexes[second]),
        ];
        let below = [nodes[first], nodes[second]];
        [nodes[first], nodes[second]] = if height == 0 {
            head.hash_values(ends, below)
        } else {
            let pairs = [
                self.children(below[0], first, height),
                self.children(below[1], second, height),
            ];
            head.hash_pairs(ends, pairs)
        };
    }
}

/// Four nodes at a time, by consecutive indexes, under one head and at one height.
#[derive(Clone, Copy)]
struct NumberedGroups {
    head: Head,
    group: Group,
    height: u32,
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
            high_half: common_high_half(first_index),
        }
    }

    /// Makes the group that of the four nodes from `first_index` on. Returns their index words.
    #[target_feature(enable = "sha2")]
    #[inline]
    fn move_to(&mut self, first_index: u32) -> Words {
        let [words_4, index_words] = ends_of_four(self.height, four_from(first_index));
        let high_half = common_high_half(first_index);
        if high_half.is_none() || high_half != self.high_half {
            self.group = Group::new(&self.head, words_4);
            self.high_half = high_half;
        }
        index_words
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
