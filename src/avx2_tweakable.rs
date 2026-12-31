// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! What a signature is made of, eight hashes at once on AVX2, a whole construction at a time: the public key of a
//! one-time key, its values up to the signed ones, the leaves and the nodes of a tree, the search of a grinding
//! counter.
//!
//! The values of a chain stay in vectors from its secret to its end (`avx2_hashes.rs`): nothing is written as bytes
//! between two hashes. When fewer than eight are left, the other lanes do the work of the last one again, and what they
//! give is dropped. What cannot be done side by side, a climb to a root or a long message, stays with the plain code,
//! which is faster than one lane out of eight.
//!
//! Every engine counts the same compressions for the same work: those that the work asks for, not the lanes left empty.
//!
//! No `unsafe` here: [`run`] is called from `avx2_lanes.rs`, once the processor has said that it has the instructions.

#![expect(
    clippy::indexing_slicing,
    reason = "every index is a lane, or a place taken modulo or at most the length of its list"
)]

use std::array::from_fn;

use crate::address::Address;
use crate::avx2_hashes::{BlockWords, Group, HEAD_WORDS, Start, length_in_bits};
use crate::avx2_vectors::{
    LANES, Values, Words, clear_registers, first_with_digit_sum, halved, high_halves, is_greater,
    is_odd, load_values, load_words, low_halves_raised, repeated, repeated_value, selected,
    store_values, sum, zero,
};
use crate::engine::{Block, HashEngine, HashValue, MAX_LANES, Sha256Engine, truncate_digest};
use crate::params::{
    ADDRESS_SIZE_BYTES, HASH_SIZE_BYTES, SHA256_BLOCK_SIZE_BYTES, SPHX_FORS_COUNT,
    WOTS_TW_CHAIN_COUNT,
};
use crate::sha256_portable::{Sha256State, WORD_SIZE_BYTES};
use crate::sha256_stream::Sha256Stream;
use crate::whole_constructions::{
    Construction, FORS_TREE_VALUES, ForsKeyFromSignature, Grind, KeyAddresses, KeyFromSignature,
    LeavesOfFors, Parents, PublicKeys, SignatureValues,
};
use crate::whole_work::{Blocks, Work};

/// The most chains of a key.
const MAX_CHAINS: usize = WOTS_TW_CHAIN_COUNT;
/// The chains of all the keys of one work.
const MAX_CHAINS_OF_KEYS: usize = MAX_LANES * MAX_CHAINS;
/// Steps from the secret of a chain to its end.
const LAST_INDEX: u8 = 15;
/// Numbers of steps that a chain may make, none included.
const STEP_COUNTS: usize = LAST_INDEX as usize + 1;
/// An index moved into the high half of a word, where the end of an address stands.
const HIGH_HALF: u32 = 16;
/// Section 5.1.1: the byte `0x80` and the length in 8 bytes.
const MIN_PADDING_BYTES: usize = 9;
/// The blocks of the longest `T`, that of the ends of [`MAX_CHAINS`] chains.
const MAX_T_BLOCKS: usize = blocks_of_values(MAX_CHAINS);

/// Does `work`, from the state that has absorbed `pk_seed`. Returns the compressions counted.
#[target_feature(enable = "avx2")]
pub(crate) fn run(start_state: &Sha256State, work: Work<'_>) -> usize {
    let start = Start::load(start_state);
    let compressions = match work {
        Work::Blocks(work) => work.run(&start, start_state),
        Work::Construction(Construction::PublicKeys(work)) => work.run(&start),
        Work::Construction(Construction::SignatureValues(work)) => work.run(&start),
        Work::Construction(Construction::KeyFromSignature(work)) => work.run(&start, start_state),
        Work::Construction(Construction::Grind(work)) => work.run(&start),
        Work::Construction(Construction::LeavesOfFors(work)) => work.run(&start),
        Work::Construction(Construction::Parents(work)) => work.run(&start),
        Work::Construction(Construction::ForsKeyFromSignature(work)) => {
            work.run(&start, start_state)
        }
    };
    clear_registers();
    compressions
}

/// The blocks that `T` takes for `value_count` values, after that of `pk_seed`.
const fn blocks_of_values(value_count: usize) -> usize {
    let message_bytes = ADDRESS_SIZE_BYTES + value_count * HASH_SIZE_BYTES + MIN_PADDING_BYTES;
    message_bytes.div_ceil(SHA256_BLOCK_SIZE_BYTES)
}

/// `T` of one list of values: its blocks wait for each other, so it runs on the plain code.
fn compress_values_alone(
    start_state: &Sha256State,
    address: &Address,
    values: &[HashValue],
) -> HashValue {
    let mut hashing = HashEngine::new(Sha256Engine::portable());
    let mut stream = Sha256Stream::resume(*start_state, SHA256_BLOCK_SIZE_BYTES as u64);
    stream.update(&mut hashing, address.as_bytes());
    stream.update(&mut hashing, values.as_flattened());
    truncate_digest(&stream.finalize(&mut hashing))
}

/// The words of the same block of eight messages.
#[target_feature(enable = "avx2")]
#[inline]
fn words_of_blocks(blocks: [&Block; LANES]) -> BlockWords {
    let quarters = blocks.map(|block| block.as_chunks::<HASH_SIZE_BYTES>().0);
    let mut words = [zero(); 16];
    let (words_of_quarters, _) = words.as_chunks_mut();
    for (number, place) in words_of_quarters.iter_mut().enumerate() {
        *place = load_values(from_fn(|lane| &quarters[lane][number]));
    }
    words
}

impl Blocks<'_> {
    #[target_feature(enable = "avx2")]
    fn run(self, start: &Start, start_state: &Sha256State) -> usize {
        if let ([block], [output]) = (self.blocks, &mut *self.outputs) {
            let mut hashing = HashEngine::new(Sha256Engine::portable());
            *output = hashing.hash_block_from_state(start_state, block);
            return 1;
        }
        for (blocks, outputs) in self
            .blocks
            .chunks(LANES)
            .zip(self.outputs.chunks_mut(LANES))
        {
            let eight = from_fn(|lane| &blocks[lane.min(blocks.len() - 1)]);
            let hashes = start.hash_blocks(std::iter::once(words_of_blocks(eight)));
            for (output, hash) in outputs.iter_mut().zip(store_values(hashes)) {
                *output = hash;
            }
        }
        self.blocks.len()
    }
}

// ---- Chains.

/// A chain: the address of its key for one kind of hash, and its number in the key.
#[derive(Clone, Copy)]
struct Chain<'key> {
    address: &'key Address,
    number: u32,
}

/// The first hash of eight chains and all the next ones have these words in common, chain by chain.
#[target_feature(enable = "avx2")]
#[inline]
fn group_of_chains(start: &Start, chains: [Chain<'_>; LANES]) -> Group {
    let mut head = [[0; LANES]; HEAD_WORDS];
    for (lane, chain) in chains.into_iter().enumerate() {
        for (words, word) in head.iter_mut().zip(first_words(chain.address)) {
            words[lane] = word;
        }
        head[HEAD_WORDS - 1][lane] += chain.number << HIGH_HALF;
    }
    Group::new(start, head.map(|words| load_words(words)))
}

/// The words of an address, but for the half that ends it.
#[inline]
fn first_words(address: &Address) -> [u32; HEAD_WORDS] {
    let (words, _) = address.as_bytes().as_chunks::<WORD_SIZE_BYTES>();
    from_fn(|place| u32::from_be_bytes(words[place]))
}

/// How eight chains walk: from which index each, and for how many steps.
struct Walk {
    starts: [u32; LANES],
    step_counts: [u32; LANES],
}

impl Walk {
    /// Walks from `values`, and returns what the chains reach. All the lanes make as many steps as the longest walk; one
    /// that has made its own keeps its value.
    #[target_feature(enable = "avx2")]
    #[inline]
    fn run(self, group: &Group, mut values: Values) -> Values {
        let most_steps = self.step_counts.iter().copied().max().unwrap_or_default();
        let step_counts = load_words(self.step_counts);
        let mut index_words = low_halves_raised(load_words(self.starts));
        for step in 0..most_steps {
            let hashed = group.hash(index_words, [values]);
            let still_walks = is_greater(step_counts, repeated(step));
            values = selected(still_walks, hashed, values);
            index_words = sum(index_words, repeated(1 << HIGH_HALF));
        }
        values
    }
}

impl PublicKeys<'_> {
    #[target_feature(enable = "avx2")]
    fn run(self, start: &Start) -> usize {
        let chain_count = self.chain_count.min(MAX_CHAINS);
        let key_count = self.keys.len().min(MAX_LANES);
        let chain_total = key_count * chain_count;
        let seed = repeated_value(self.secret_seed);
        let mut ends = [[0; HASH_SIZE_BYTES]; MAX_CHAINS_OF_KEYS];
        for first in (0..chain_total).step_by(LANES) {
            // The chains follow each other from one key to the next, so that only the last group may not be full.
            let places: [usize; LANES] = from_fn(|lane| (first + lane).min(chain_total - 1));
            let keys = places.map(|place| &self.keys[place / chain_count]);
            #[expect(clippy::cast_possible_truncation, reason = "at most 35 chains")]
            let numbers = places.map(|place| (place % chain_count) as u32);
            let chains_of = |address: fn(&KeyAddresses) -> &Address| {
                from_fn(|lane| Chain {
                    address: address(keys[lane]),
                    number: numbers[lane],
                })
            };
            let secrets = group_of_chains(start, chains_of(|key| &key.secrets));
            let steps = group_of_chains(start, chains_of(|key| &key.chains));
            let whole_chains = Walk {
                starts: [0; LANES],
                step_counts: [u32::from(LAST_INDEX); LANES],
            };
            let reached = whole_chains.run(&steps, secrets.hash(zero(), [seed]));
            let group_ends = ends[first..chain_total].iter_mut();
            for (end, value) in group_ends.zip(store_values(reached)) {
                *end = value;
            }
        }
        self.compress_ends(start, &ends, chain_count);
        key_count * (chain_count * STEP_COUNTS + blocks_of_values(chain_count))
    }

    /// `T` of the ends of the chains of each key, the keys side by side.
    #[target_feature(enable = "avx2")]
    #[inline]
    fn compress_ends(self, start: &Start, ends: &[HashValue], chain_count: usize) {
        let mut messages = [[[0; SHA256_BLOCK_SIZE_BYTES]; MAX_T_BLOCKS]; MAX_LANES];
        for ((message, key), key_ends) in messages
            .iter_mut()
            .zip(self.keys)
            .zip(ends.chunks_exact(chain_count))
        {
            write_message(message, &key.public_key, key_ends);
        }
        let last_key = self.keys.len().min(MAX_LANES) - 1;
        let blocks = (0..blocks_of_values(chain_count))
            .map(|number| words_of_blocks(from_fn(|lane| &messages[lane.min(last_key)][number])));
        let public_keys = store_values(start.hash_blocks(blocks));
        for (output, public_key) in self.outputs.iter_mut().zip(public_keys) {
            *output = public_key;
        }
    }
}

/// The message of `T` after the block of `pk_seed`, padding included, in `blocks`, all zero before.
fn write_message(blocks: &mut [Block; MAX_T_BLOCKS], address: &Address, values: &[HashValue]) {
    let value_bytes = values.as_flattened();
    let message_end = ADDRESS_SIZE_BYTES + value_bytes.len();
    let padded_end = blocks_of_values(values.len()) * SHA256_BLOCK_SIZE_BYTES;
    let bytes = blocks.as_flattened_mut();
    bytes[..ADDRESS_SIZE_BYTES].copy_from_slice(address.as_bytes());
    bytes[ADDRESS_SIZE_BYTES..message_end].copy_from_slice(value_bytes);
    bytes[message_end] = 0x80;
    bytes[padded_end - WORD_SIZE_BYTES..padded_end]
        .copy_from_slice(&length_in_bits(values.len()).to_be_bytes());
}

/// The chains of one key, those that make the most steps first. A chain that walks further than those beside it leaves
/// their lanes idle: sorted, they walk about as far as each other. The step counts are those of a signature, which is
/// public.
fn longest_walks_first(step_counts: &[u8]) -> ([usize; MAX_CHAINS], usize) {
    let mut sorted = [0; MAX_CHAINS];
    let mut sorted_count = 0;
    for steps in (0..=LAST_INDEX).rev() {
        for (chain, chain_steps) in step_counts.iter().enumerate().take(MAX_CHAINS) {
            if *chain_steps == steps {
                sorted[sorted_count] = chain;
                sorted_count += 1;
            }
        }
    }
    (sorted, sorted_count)
}

impl SignatureValues<'_> {
    #[target_feature(enable = "avx2")]
    fn run(self, start: &Start) -> usize {
        let chain_count = self.values.len().min(self.indexes.len()).min(MAX_CHAINS);
        let indexes = &self.indexes[..chain_count];
        let seed = repeated_value(self.secret_seed);
        let (sorted, sorted_count) = longest_walks_first(indexes);
        for group in sorted[..sorted_count].chunks(LANES) {
            let chains: [usize; LANES] = from_fn(|lane| group[lane.min(group.len() - 1)]);
            let secrets = group_of_chains(start, chains_of_one_key(&self.key.secrets, chains));
            let steps = group_of_chains(start, chains_of_one_key(&self.key.chains, chains));
            let up_to_the_indexes = Walk {
                starts: [0; LANES],
                step_counts: chains.map(|chain| u32::from(indexes[chain])),
            };
            let reached = up_to_the_indexes.run(&steps, secrets.hash(zero(), [seed]));
            for (chain, value) in chains.into_iter().zip(store_values(reached)) {
                self.values[chain] = value;
            }
        }
        chain_count + sum_of_steps(indexes)
    }
}

fn sum_of_steps(step_counts: &[u8]) -> usize {
    step_counts.iter().map(|steps| usize::from(*steps)).sum()
}

#[inline]
fn chains_of_one_key(address: &Address, numbers: [usize; LANES]) -> [Chain<'_>; LANES] {
    #[expect(clippy::cast_possible_truncation, reason = "at most 35 chains")]
    numbers.map(|number| Chain {
        address,
        number: number as u32,
    })
}

impl KeyFromSignature<'_> {
    #[target_feature(enable = "avx2")]
    fn run(self, start: &Start, start_state: &Sha256State) -> usize {
        let chain_count = self.values.len().min(self.indexes.len()).min(MAX_CHAINS);
        let mut step_counts = [0; MAX_CHAINS];
        for (steps, index) in step_counts.iter_mut().zip(self.indexes) {
            *steps = LAST_INDEX.saturating_sub(*index);
        }
        let step_counts = &step_counts[..chain_count];
        let mut ends = [[0; HASH_SIZE_BYTES]; MAX_CHAINS];
        let (sorted, sorted_count) = longest_walks_first(step_counts);
        for group in sorted[..sorted_count].chunks(LANES) {
            let chains: [usize; LANES] = from_fn(|lane| group[lane.min(group.len() - 1)]);
            let steps = group_of_chains(start, chains_of_one_key(self.chains, chains));
            let to_the_ends = Walk {
                starts: chains.map(|chain| u32::from(self.indexes[chain])),
                step_counts: chains.map(|chain| u32::from(step_counts[chain])),
            };
            let values = load_values(chains.map(|chain| &self.values[chain]));
            for (chain, end) in chains
                .into_iter()
                .zip(store_values(to_the_ends.run(&steps, values)))
            {
                ends[chain] = end;
            }
        }
        *self.output = compress_values_alone(start_state, self.public_key, &ends[..chain_count]);
        sum_of_steps(step_counts) + blocks_of_values(chain_count)
    }
}

impl Grind<'_> {
    /// Tries the counters in order, eight at a time. The counter is in the word 12 of the block: the rounds before it
    /// are done once.
    #[target_feature(enable = "avx2")]
    fn run(self, start: &Start) -> usize {
        let words = words_of_blocks([self.block_of_counter_zero; LANES]);
        let before_the_counter = start.before_the_counter(&words);
        let counter_count = usize::from(u16::MAX) + 1;
        for first in (0..=u16::MAX).step_by(LANES) {
            let hashes = before_the_counter.hash_counters(eight_from(u32::from(first)));
            if let Some(lane) = first_with_digit_sum(hashes, self.digit_sum) {
                #[expect(clippy::cast_possible_truncation, reason = "a lane, below 8")]
                let counter = first + lane as u16;
                *self.found = Some((counter, store_values(hashes)[lane]));
                // The plain code tries four counters at a time: the count is that of its groups.
                return (usize::from(counter) / MAX_LANES + 1) * MAX_LANES;
            }
        }
        counter_count
    }
}

// ---- Trees.

/// Eight consecutive indexes.
#[target_feature(enable = "avx2")]
#[inline]
fn eight_from(first_index: u32) -> Words {
    sum(repeated(first_index), load_words([0, 1, 2, 3, 4, 5, 6, 7]))
}

/// The nodes of one height, eight at a time by consecutive indexes.
struct NumberedNodes<'work> {
    start: &'work Start,
    address: [u32; HEAD_WORDS],
    height: u32,
    group: Group,
    /// The high half of the first and of the last index that `group` is for. It changes once in 65,536.
    high_halves: [u32; 2],
}

impl<'work> NumberedNodes<'work> {
    #[target_feature(enable = "avx2")]
    #[inline]
    fn new(
        start: &'work Start,
        address: &Address,
        height: u32,
        first_index: u32,
    ) -> NumberedNodes<'work> {
        let address = first_words(address);
        NumberedNodes {
            start,
            address,
            height,
            group: group_of_nodes(start, address, height, eight_from(first_index)),
            high_halves: high_halves_of_eight(first_index),
        }
    }

    /// `PRF`, `F` or `H` for the eight nodes from `first_index` on.
    #[target_feature(enable = "avx2")]
    #[inline]
    fn hash<const VALUES: usize>(&mut self, first_index: u32, values: [Values; VALUES]) -> Values {
        let indexes = eight_from(first_index);
        let high_halves = high_halves_of_eight(first_index);
        if high_halves != self.high_halves {
            self.group = group_of_nodes(self.start, self.address, self.height, indexes);
            self.high_halves = high_halves;
        }
        self.group.hash(low_halves_raised(indexes), values)
    }
}

/// The hashes of the nodes at `height` with these indexes.
#[target_feature(enable = "avx2")]
#[inline]
fn group_of_nodes(start: &Start, address: [u32; HEAD_WORDS], height: u32, indexes: Words) -> Group {
    let mut head = address.map(|word| repeated(word));
    head[HEAD_WORDS - 1] = sum(repeated(height << HIGH_HALF), high_halves(indexes));
    Group::new(start, head)
}

fn high_halves_of_eight(first_index: u32) -> [u32; 2] {
    #[expect(clippy::cast_possible_truncation, reason = "a constant: 8")]
    let last_index = first_index.wrapping_add(LANES as u32 - 1);
    [first_index >> HIGH_HALF, last_index >> HIGH_HALF]
}

impl LeavesOfFors<'_> {
    #[target_feature(enable = "avx2")]
    fn run(self, start: &Start) -> usize {
        let mut secrets = NumberedNodes::new(start, self.secrets, 0, self.first_index);
        let mut nodes = NumberedNodes::new(start, self.nodes, 0, self.first_index);
        let seed = repeated_value(self.secret_seed);
        let leaf_groups = self.leaves.chunks_mut(LANES);
        for (leaves, first_index) in leaf_groups.zip((self.first_index..).step_by(LANES)) {
            let values = secrets.hash(first_index, [seed]);
            let hashed = store_values(nodes.hash(first_index, [values]));
            for (leaf, value) in leaves.iter_mut().zip(hashed) {
                *leaf = value;
            }
        }
        2 * self.leaves.len()
    }
}

impl Parents<'_> {
    #[target_feature(enable = "avx2")]
    fn run(self, start: &Start) -> usize {
        let mut nodes =
            NumberedNodes::new(start, self.nodes_address, self.height, self.first_index);
        let (pairs, _) = self.children.as_chunks::<2>();
        let groups = pairs.chunks(LANES).zip(self.outputs.chunks_mut(LANES));
        for ((group_pairs, parents), first_index) in groups.zip((self.first_index..).step_by(LANES))
        {
            let eight: [&[HashValue; 2]; LANES] =
                from_fn(|lane| &group_pairs[lane.min(group_pairs.len() - 1)]);
            let lefts = load_values(eight.map(|[left, _]| left));
            let rights = load_values(eight.map(|[_, right]| right));
            let hashed = store_values(nodes.hash(first_index, [lefts, rights]));
            for (parent, value) in parents.iter_mut().zip(hashed) {
                *parent = value;
            }
        }
        self.outputs.len()
    }
}

impl ForsKeyFromSignature<'_> {
    /// The trees climb side by side, eight of them, then the two others.
    #[target_feature(enable = "avx2")]
    fn run(self, start: &Start, start_state: &Sha256State) -> usize {
        let mut roots = [[0; HASH_SIZE_BYTES]; SPHX_FORS_COUNT];
        for (group_roots, first) in roots.chunks_mut(LANES).zip((0..).step_by(LANES)) {
            let trees = from_fn(|lane| (first + lane).min(SPHX_FORS_COUNT - 1));
            for (root, value) in group_roots.iter_mut().zip(self.climb(start, trees)) {
                *root = value;
            }
        }
        *self.output = compress_values_alone(start_state, self.roots_address, &roots);
        SPHX_FORS_COUNT * FORS_TREE_VALUES + blocks_of_values(SPHX_FORS_COUNT)
    }

    /// The roots of eight trees, from what the signature holds of each.
    #[target_feature(enable = "avx2")]
    #[inline]
    fn climb(&self, start: &Start, trees: [usize; LANES]) -> [HashValue; LANES] {
        let address = first_words(self.nodes_address);
        let mut indexes = load_words(trees.map(|tree| self.leaf_indexes[tree]));
        let secrets = load_values(trees.map(|tree| &self.trees[tree][0]));
        let leaves = group_of_nodes(start, address, 0, indexes);
        let mut nodes = leaves.hash(low_halves_raised(indexes), [secrets]);
        for (height, place) in (1..).zip(1..FORS_TREE_VALUES) {
            let siblings = load_values(trees.map(|tree| &self.trees[tree][place]));
            // A node is on the right when its index is odd. No branch: one guess in two would be wrong.
            let is_on_the_right = is_odd(indexes);
            let lefts = selected(is_on_the_right, siblings, nodes);
            let rights = selected(is_on_the_right, nodes, siblings);
            indexes = halved(indexes);
            let parents = group_of_nodes(start, address, height, indexes);
            nodes = parents.hash(low_halves_raised(indexes), [lefts, rights]);
        }
        store_values(nodes)
    }
}
