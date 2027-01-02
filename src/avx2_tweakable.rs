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
//!
//! The loops go by index, and a list of references is read through a small function: the tools of the machine-checked
//! proofs read neither iterators nor such a list inside a loop.

#![expect(
    clippy::indexing_slicing,
    reason = "every index is a lane, or a place taken modulo or at most the length of its list"
)]

use crate::address::Address;
use crate::avx2_hashes::{BlockWords, Group, HEAD_WORDS, Start, length_in_bits};
use crate::avx2_vectors::{
    LANES, Values, WORDS_PER_VALUE, Words, clear_registers, first_with_digit_sum, halved,
    high_halves, is_greater, is_odd, load_values, load_words, low_halves_raised, repeated,
    repeated_value, selected, store_values, sum, whole_chunks, zero,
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
/// The counters of `H_grind`, of 16 bits.
const COUNTER_COUNT: usize = 1 << u16::BITS;
/// Indexes hashed at once: one for each lane.
const INDEXES_TOGETHER: u32 = 8;
const _: () = assert!(INDEXES_TOGETHER as usize == LANES);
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
    hash_address: &Address,
    values: &[HashValue],
) -> HashValue {
    let mut hashing = HashEngine::new(Sha256Engine::portable());
    let mut stream = Sha256Stream::resume(*start_state, SHA256_BLOCK_SIZE_BYTES as u64);
    stream.update(&mut hashing, hash_address.as_bytes());
    stream.update(&mut hashing, values.as_flattened());
    truncate_digest(&stream.finalize(&mut hashing))
}

/// The places of eight items from `first` on, in a list of `count`: the last one again in the lanes left over.
#[inline]
fn eight_places(first: usize, count: usize) -> [usize; LANES] {
    let last = count - 1;
    [
        first.min(last),
        (first + 1).min(last),
        (first + 2).min(last),
        (first + 3).min(last),
        (first + 4).min(last),
        (first + 5).min(last),
        (first + 6).min(last),
        (first + 7).min(last),
    ]
}

/// The values at eight places of a list.
#[target_feature(enable = "avx2")]
#[inline]
fn load_from(values: &[HashValue], places: [usize; LANES]) -> Values {
    load_values([
        &values[places[0]],
        &values[places[1]],
        &values[places[2]],
        &values[places[3]],
        &values[places[4]],
        &values[places[5]],
        &values[places[6]],
        &values[places[7]],
    ])
}

/// The hashes of a group from `first` on, those of the lanes left over dropped.
#[inline]
fn write_hashes(outputs: &mut [HashValue], first: usize, hashes: [HashValue; LANES]) {
    let count = LANES.min(outputs.len() - first);
    let mut lane = 0;
    while lane < count {
        outputs[first + lane] = hashes[lane];
        lane += 1;
    }
}

/// The words of the same block of eight messages.
#[target_feature(enable = "avx2")]
#[inline]
fn words_of_blocks(blocks: [&Block; LANES]) -> BlockWords {
    let [first, second, third, fourth] = [
        load_values(quarters_of_blocks(blocks, 0)),
        load_values(quarters_of_blocks(blocks, 1)),
        load_values(quarters_of_blocks(blocks, 2)),
        load_values(quarters_of_blocks(blocks, 3)),
    ];
    let mut words = [zero(); 16];
    words[..WORDS_PER_VALUE].copy_from_slice(&first);
    words[WORDS_PER_VALUE..2 * WORDS_PER_VALUE].copy_from_slice(&second);
    words[2 * WORDS_PER_VALUE..3 * WORDS_PER_VALUE].copy_from_slice(&third);
    words[3 * WORDS_PER_VALUE..].copy_from_slice(&fourth);
    words
}

/// The quarter `number` of each of eight blocks.
#[inline]
fn quarters_of_blocks(blocks: [&Block; LANES], number: usize) -> [&HashValue; LANES] {
    [
        quarter_of(blocks[0], number),
        quarter_of(blocks[1], number),
        quarter_of(blocks[2], number),
        quarter_of(blocks[3], number),
        quarter_of(blocks[4], number),
        quarter_of(blocks[5], number),
        quarter_of(blocks[6], number),
        quarter_of(blocks[7], number),
    ]
}

#[inline]
fn quarter_of(block: &Block, number: usize) -> &HashValue {
    &whole_chunks::<u8, HASH_SIZE_BYTES>(block)[number]
}

impl Blocks<'_> {
    #[target_feature(enable = "avx2")]
    fn run(self, start: &Start, start_state: &Sha256State) -> usize {
        if self.blocks.len() == 1 && self.outputs.len() == 1 {
            let mut hashing = HashEngine::new(Sha256Engine::portable());
            self.outputs[0] = hashing.hash_block_from_state(start_state, &self.blocks[0]);
            return 1;
        }
        hash_all_blocks(start, self.blocks, self.outputs);
        self.blocks.len()
    }
}

#[target_feature(enable = "avx2")]
#[inline]
fn hash_all_blocks(start: &Start, blocks: &[Block], outputs: &mut [HashValue]) {
    let block_count = blocks.len().min(outputs.len());
    let mut first = 0;
    while first < block_count {
        let hashes = start.after_blocks(words_of_group(blocks, first)).hashes();
        write_hashes(outputs, first, store_values(hashes));
        first += LANES;
    }
}

/// The words of up to eight blocks from `first` on, one of each message.
#[target_feature(enable = "avx2")]
#[inline]
fn words_of_group(blocks: &[Block], first: usize) -> BlockWords {
    let places = eight_places(first, blocks.len());
    words_of_blocks([
        &blocks[places[0]],
        &blocks[places[1]],
        &blocks[places[2]],
        &blocks[places[3]],
        &blocks[places[4]],
        &blocks[places[5]],
        &blocks[places[6]],
        &blocks[places[7]],
    ])
}

// ---- Chains.

/// The words that the addresses of a chain have in common: those of `address`, its key's for one kind of hash, with
/// the number of the chain in the key.
#[inline]
fn head_of_chain(address: &Address, number: usize) -> [u32; HEAD_WORDS] {
    let mut head = first_words(address);
    #[expect(clippy::cast_possible_truncation, reason = "at most 35 chains")]
    let number = number as u32;
    head[HEAD_WORDS - 1] += number << HIGH_HALF;
    head
}

/// The heads of eight chains of one key.
#[inline]
fn heads_of_one_key(address: &Address, numbers: [usize; LANES]) -> [[u32; HEAD_WORDS]; LANES] {
    let mut heads = [[0; HEAD_WORDS]; LANES];
    let mut lane = 0;
    while lane < LANES {
        heads[lane] = head_of_chain(address, numbers[lane]);
        lane += 1;
    }
    heads
}

/// The first hash of eight chains and all the next ones have these words in common, chain by chain.
#[target_feature(enable = "avx2")]
#[inline]
fn group_of_chains(start: &Start, heads: [[u32; HEAD_WORDS]; LANES]) -> Group {
    let mut words = [[0; LANES]; HEAD_WORDS];
    let mut lane = 0;
    while lane < LANES {
        let mut place = 0;
        while place < HEAD_WORDS {
            words[place][lane] = heads[lane][place];
            place += 1;
        }
        lane += 1;
    }
    let head = [
        load_words(words[0]),
        load_words(words[1]),
        load_words(words[2]),
        load_words(words[3]),
        load_words(words[4]),
    ];
    Group::new(start, head)
}

/// The words of an address, but for the half that ends it.
#[inline]
fn first_words(hash_address: &Address) -> [u32; HEAD_WORDS] {
    let words = whole_chunks::<u8, WORD_SIZE_BYTES>(hash_address.as_bytes());
    [
        u32::from_be_bytes(words[0]),
        u32::from_be_bytes(words[1]),
        u32::from_be_bytes(words[2]),
        u32::from_be_bytes(words[3]),
        u32::from_be_bytes(words[4]),
    ]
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
        let most_steps = greatest(self.step_counts);
        let step_counts = load_words(self.step_counts);
        let mut index_words = low_halves_raised(load_words(self.starts));
        let mut step = 0;
        while step < most_steps {
            let hashed = group.hash(index_words, [values]);
            let still_walks = is_greater(step_counts, repeated(step));
            values = selected(still_walks, hashed, values);
            index_words = sum(index_words, repeated(1 << HIGH_HALF));
            step += 1;
        }
        values
    }
}

#[inline]
fn greatest(step_counts: [u32; LANES]) -> u32 {
    let mut most_steps = 0;
    let mut lane = 0;
    while lane < LANES {
        most_steps = most_steps.max(step_counts[lane]);
        lane += 1;
    }
    most_steps
}

impl PublicKeys<'_> {
    #[target_feature(enable = "avx2")]
    fn run(self, start: &Start) -> usize {
        let chain_count = self.chain_count.min(MAX_CHAINS);
        let key_count = self.keys.len().min(MAX_LANES);
        let chain_total = key_count * chain_count;
        let seed = repeated_value(self.secret_seed);
        let mut ends = [[0; HASH_SIZE_BYTES]; MAX_CHAINS_OF_KEYS];
        let mut first = 0;
        while first < chain_total {
            // The chains follow each other from one key to the next, so that only the last group may not be full.
            let places = eight_places(first, chain_total);
            let [secret_heads, step_heads] = heads_of_keys(self.keys, chain_count, places);
            let secrets = group_of_chains(start, secret_heads);
            let steps = group_of_chains(start, step_heads);
            let whole_chains = Walk {
                starts: [0; LANES],
                step_counts: [u32::from(LAST_INDEX); LANES],
            };
            let reached = whole_chains.run(&steps, secrets.hash(zero(), [seed]));
            write_hashes(&mut ends[..chain_total], first, store_values(reached));
            first += LANES;
        }
        let public_keys = compress_ends(start, &self.keys[..key_count], &ends, chain_count);
        write_hashes(self.outputs, 0, store_values(public_keys));
        key_count * (chain_count * STEP_COUNTS + blocks_of_values(chain_count))
    }
}

/// The heads of eight chains of several keys, `chain_count` for each: those of their secrets, then those of their steps.
#[inline]
fn heads_of_keys(
    keys: &[KeyAddresses],
    chain_count: usize,
    places: [usize; LANES],
) -> [[[u32; HEAD_WORDS]; LANES]; 2] {
    let [mut secrets, mut steps] = [[[0; HEAD_WORDS]; LANES]; 2];
    let mut lane = 0;
    while lane < LANES {
        let key = &keys[places[lane] / chain_count];
        let number = places[lane] % chain_count;
        secrets[lane] = head_of_chain(&key.secrets, number);
        steps[lane] = head_of_chain(&key.chains, number);
        lane += 1;
    }
    [secrets, steps]
}

/// `T` of the ends of the chains of each key, the keys side by side.
#[target_feature(enable = "avx2")]
#[inline]
fn compress_ends(
    start: &Start,
    keys: &[KeyAddresses],
    ends: &[HashValue],
    chain_count: usize,
) -> Values {
    let mut messages = [[[0; SHA256_BLOCK_SIZE_BYTES]; MAX_T_BLOCKS]; MAX_LANES];
    let mut number = 0;
    while number < keys.len() {
        let key_ends = &ends[number * chain_count..(number + 1) * chain_count];
        write_message(&mut messages[number], &keys[number].public_key, key_ends);
        number += 1;
    }
    let places = eight_places(0, keys.len());
    let block_count = blocks_of_values(chain_count);
    let mut after_blocks = *start;
    let mut block = 0;
    while block < block_count {
        after_blocks = after_blocks.after_blocks(words_of_messages(&messages, places, block));
        block += 1;
    }
    after_blocks.hashes()
}

/// The words of the block `number` of eight of the messages.
#[target_feature(enable = "avx2")]
#[inline]
fn words_of_messages(
    messages: &[[Block; MAX_T_BLOCKS]; MAX_LANES],
    places: [usize; LANES],
    number: usize,
) -> BlockWords {
    words_of_blocks([
        &messages[places[0]][number],
        &messages[places[1]][number],
        &messages[places[2]][number],
        &messages[places[3]][number],
        &messages[places[4]][number],
        &messages[places[5]][number],
        &messages[places[6]][number],
        &messages[places[7]][number],
    ])
}

/// The message of `T` after the block of `pk_seed`, padding included, in `blocks`, all zero before.
fn write_message(blocks: &mut [Block; MAX_T_BLOCKS], hash_address: &Address, values: &[HashValue]) {
    let value_bytes = values.as_flattened();
    let message_end = ADDRESS_SIZE_BYTES + value_bytes.len();
    let padded_end = blocks_of_values(values.len()) * SHA256_BLOCK_SIZE_BYTES;
    let bytes = blocks.as_flattened_mut();
    bytes[..ADDRESS_SIZE_BYTES].copy_from_slice(hash_address.as_bytes());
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
    let chain_count = step_counts.len().min(MAX_CHAINS);
    let mut more_steps = LAST_INDEX + 1;
    while more_steps > 0 {
        more_steps -= 1;
        let mut chain = 0;
        while chain < chain_count {
            if step_counts[chain] == more_steps {
                sorted[sorted_count] = chain;
                sorted_count += 1;
            }
            chain += 1;
        }
    }
    (sorted, sorted_count)
}

/// For eight chains, what a list says of each.
#[inline]
fn of_chains(list: &[u8], chains: [usize; LANES]) -> [u32; LANES] {
    let mut of_lanes = [0; LANES];
    let mut lane = 0;
    while lane < LANES {
        of_lanes[lane] = u32::from(list[chains[lane]]);
        lane += 1;
    }
    of_lanes
}

/// The eight chains from `first` on among the first `count` of `sorted`.
#[inline]
fn eight_chains(sorted: &[usize; MAX_CHAINS], first: usize, count: usize) -> [usize; LANES] {
    let places = eight_places(first, count);
    let mut chains = [0; LANES];
    let mut lane = 0;
    while lane < LANES {
        chains[lane] = sorted[places[lane]];
        lane += 1;
    }
    chains
}

/// The values that eight chains reach, in their places.
#[inline]
fn write_chains(values: &mut [HashValue], chains: [usize; LANES], reached: [HashValue; LANES]) {
    let mut lane = 0;
    while lane < LANES {
        values[chains[lane]] = reached[lane];
        lane += 1;
    }
}

impl SignatureValues<'_> {
    #[target_feature(enable = "avx2")]
    fn run(self, start: &Start) -> usize {
        let chain_count = self.values.len().min(self.indexes.len()).min(MAX_CHAINS);
        let indexes = &self.indexes[..chain_count];
        let seed = repeated_value(self.secret_seed);
        let (sorted, sorted_count) = longest_walks_first(indexes);
        let mut first = 0;
        while first < sorted_count {
            let chains = eight_chains(&sorted, first, sorted_count);
            let secrets = group_of_chains(start, heads_of_one_key(&self.key.secrets, chains));
            let steps = group_of_chains(start, heads_of_one_key(&self.key.chains, chains));
            let up_to_the_indexes = Walk {
                starts: [0; LANES],
                step_counts: of_chains(indexes, chains),
            };
            let reached = up_to_the_indexes.run(&steps, secrets.hash(zero(), [seed]));
            write_chains(self.values, chains, store_values(reached));
            first += LANES;
        }
        chain_count + sum_of_steps(indexes)
    }
}

fn sum_of_steps(step_counts: &[u8]) -> usize {
    let mut total = 0;
    let mut chain = 0;
    while chain < step_counts.len() {
        total += usize::from(step_counts[chain]);
        chain += 1;
    }
    total
}

impl KeyFromSignature<'_> {
    #[target_feature(enable = "avx2")]
    fn run(self, start: &Start, start_state: &Sha256State) -> usize {
        let chain_count = self.values.len().min(self.indexes.len()).min(MAX_CHAINS);
        let step_counts = &steps_to_the_ends(self.indexes)[..chain_count];
        let mut ends = [[0; HASH_SIZE_BYTES]; MAX_CHAINS];
        let (sorted, sorted_count) = longest_walks_first(step_counts);
        let mut first = 0;
        while first < sorted_count {
            let chains = eight_chains(&sorted, first, sorted_count);
            let steps = group_of_chains(start, heads_of_one_key(self.chains, chains));
            let to_the_ends = Walk {
                starts: of_chains(self.indexes, chains),
                step_counts: of_chains(step_counts, chains),
            };
            let reached = to_the_ends.run(&steps, load_from(self.values, chains));
            write_chains(&mut ends, chains, store_values(reached));
            first += LANES;
        }
        *self.output = compress_values_alone(start_state, self.public_key, &ends[..chain_count]);
        sum_of_steps(step_counts) + blocks_of_values(chain_count)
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

impl Grind<'_> {
    /// Tries the counters in order, eight at a time. The counter is in the word 12 of the block: the rounds before it
    /// are done once.
    #[target_feature(enable = "avx2")]
    fn run(self, start: &Start) -> usize {
        let words = words_of_blocks([self.block_of_counter_zero; LANES]);
        let before_the_counter = start.before_the_counter(&words);
        let mut first = 0;
        while first < COUNTER_COUNT {
            #[expect(clippy::cast_possible_truncation, reason = "a counter below 2**16")]
            let hashes = before_the_counter.hash_counters(eight_from(first as u32));
            if let Some(lane) = first_with_digit_sum(hashes, self.digit_sum) {
                let counter = first + lane;
                #[expect(clippy::cast_possible_truncation, reason = "a counter below 2**16")]
                let found = (counter as u16, store_values(hashes)[lane]);
                *self.found = Some(found);
                // The plain code tries four counters at a time: the count is that of its groups.
                return (counter / MAX_LANES + 1) * MAX_LANES;
            }
            first += LANES;
        }
        COUNTER_COUNT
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
struct NumberedNodes {
    address: [u32; HEAD_WORDS],
    height: u32,
    /// The first index of the next eight nodes.
    next_index: u32,
    group: Group,
    /// The high half of the first and of the last index that `group` is for. It changes once in 65,536.
    high_halves: [u32; 2],
}

impl NumberedNodes {
    #[target_feature(enable = "avx2")]
    #[inline]
    fn new(start: &Start, address: &Address, height: u32, first_index: u32) -> NumberedNodes {
        let address = first_words(address);
        NumberedNodes {
            address,
            height,
            next_index: first_index,
            group: group_of_nodes(start, address, height, eight_from(first_index)),
            high_halves: high_halves_of_eight(first_index),
        }
    }

    /// `PRF`, `F` or `H` for the next eight nodes.
    #[target_feature(enable = "avx2")]
    #[inline]
    fn hash_next_eight<const VALUES: usize>(
        &mut self,
        start: &Start,
        values: [Values; VALUES],
    ) -> Values {
        let first_index = self.next_index;
        self.next_index = first_index.wrapping_add(INDEXES_TOGETHER);
        let indexes = eight_from(first_index);
        let high_halves = high_halves_of_eight(first_index);
        if high_halves != self.high_halves {
            self.group = group_of_nodes(start, self.address, self.height, indexes);
            self.high_halves = high_halves;
        }
        self.group.hash(low_halves_raised(indexes), values)
    }

    /// `H` on pairs, for the next nodes.
    #[target_feature(enable = "avx2")]
    #[inline]
    fn hash_all_pairs(
        mut self,
        start: &Start,
        pairs: &[[HashValue; 2]],
        outputs: &mut [HashValue],
    ) {
        let pair_count = pairs.len().min(outputs.len());
        let mut first = 0;
        while first < pair_count {
            let places = eight_places(first, pairs.len());
            let children = [load_side(pairs, places, 0), load_side(pairs, places, 1)];
            let hashed = self.hash_next_eight(start, children);
            write_hashes(outputs, first, store_values(hashed));
            first += LANES;
        }
    }
}

/// The hashes of the nodes at `height` with these indexes.
#[target_feature(enable = "avx2")]
#[inline]
fn group_of_nodes(start: &Start, address: [u32; HEAD_WORDS], height: u32, indexes: Words) -> Group {
    let head = [
        repeated(address[0]),
        repeated(address[1]),
        repeated(address[2]),
        repeated(address[3]),
        sum(repeated(height << HIGH_HALF), high_halves(indexes)),
    ];
    Group::new(start, head)
}

fn high_halves_of_eight(first_index: u32) -> [u32; 2] {
    let last_index = first_index.wrapping_add(INDEXES_TOGETHER - 1);
    [first_index >> HIGH_HALF, last_index >> HIGH_HALF]
}

impl LeavesOfFors<'_> {
    #[target_feature(enable = "avx2")]
    fn run(self, start: &Start) -> usize {
        let mut secrets = NumberedNodes::new(start, self.secrets, 0, self.first_index);
        let mut nodes = NumberedNodes::new(start, self.nodes, 0, self.first_index);
        let seed = repeated_value(self.secret_seed);
        let mut first = 0;
        while first < self.leaves.len() {
            let values = secrets.hash_next_eight(start, [seed]);
            let hashed = nodes.hash_next_eight(start, [values]);
            write_hashes(self.leaves, first, store_values(hashed));
            first += LANES;
        }
        2 * self.leaves.len()
    }
}

impl Parents<'_> {
    #[target_feature(enable = "avx2")]
    fn run(self, start: &Start) -> usize {
        let nodes = NumberedNodes::new(start, self.nodes_address, self.height, self.first_index);
        let pairs = whole_chunks::<HashValue, 2>(self.children);
        nodes.hash_all_pairs(start, pairs, self.outputs);
        self.outputs.len()
    }
}

/// The left children of eight pairs, or the right ones: those at `side` of each.
#[target_feature(enable = "avx2")]
#[inline]
fn load_side(pairs: &[[HashValue; 2]], places: [usize; LANES], side: usize) -> Values {
    load_values([
        &pairs[places[0]][side],
        &pairs[places[1]][side],
        &pairs[places[2]][side],
        &pairs[places[3]][side],
        &pairs[places[4]][side],
        &pairs[places[5]][side],
        &pairs[places[6]][side],
        &pairs[places[7]][side],
    ])
}

impl ForsKeyFromSignature<'_> {
    /// The trees climb side by side, eight of them, then the two others.
    #[target_feature(enable = "avx2")]
    fn run(self, start: &Start, start_state: &Sha256State) -> usize {
        let address = first_words(self.nodes_address);
        let trees = Trees {
            leaf_indexes: self.leaf_indexes,
            values: self.trees,
        };
        let mut roots = [[0; HASH_SIZE_BYTES]; SPHX_FORS_COUNT];
        let mut first = 0;
        while first < SPHX_FORS_COUNT {
            let places = eight_places(first, SPHX_FORS_COUNT);
            write_hashes(&mut roots, first, trees.climb(start, address, places));
            first += LANES;
        }
        *self.output = compress_values_alone(start_state, self.roots_address, &roots);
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
    /// The leaf indexes of eight trees.
    #[target_feature(enable = "avx2")]
    #[inline]
    fn load_indexes(self, trees: [usize; LANES]) -> Words {
        let mut indexes = [0; LANES];
        let mut lane = 0;
        while lane < LANES {
            indexes[lane] = self.leaf_indexes[trees[lane]];
            lane += 1;
        }
        load_words(indexes)
    }

    /// What the signature holds of eight trees at `place`.
    #[target_feature(enable = "avx2")]
    #[inline]
    fn load_values(self, trees: [usize; LANES], place: usize) -> Values {
        load_values([
            &self.values[trees[0]][place],
            &self.values[trees[1]][place],
            &self.values[trees[2]][place],
            &self.values[trees[3]][place],
            &self.values[trees[4]][place],
            &self.values[trees[5]][place],
            &self.values[trees[6]][place],
            &self.values[trees[7]][place],
        ])
    }

    /// The roots of eight trees.
    #[target_feature(enable = "avx2")]
    #[inline]
    fn climb(
        self,
        start: &Start,
        address: [u32; HEAD_WORDS],
        trees: [usize; LANES],
    ) -> [HashValue; LANES] {
        let mut indexes = self.load_indexes(trees);
        let secrets = self.load_values(trees, 0);
        let leaves = group_of_nodes(start, address, 0, indexes);
        let mut nodes = leaves.hash(low_halves_raised(indexes), [secrets]);
        let mut height = 0;
        let mut place = 1;
        while place < FORS_TREE_VALUES {
            height += 1;
            let siblings = self.load_values(trees, place);
            // A node is on the right when its index is odd. No branch: one guess in two would be wrong.
            let is_on_the_right = is_odd(indexes);
            let lefts = selected(is_on_the_right, siblings, nodes);
            let rights = selected(is_on_the_right, nodes, siblings);
            indexes = halved(indexes);
            let parents = group_of_nodes(start, address, height, indexes);
            nodes = parents.hash(low_halves_raised(indexes), [lefts, rights]);
            place += 1;
        }
        store_values(nodes)
    }
}

/// What surrounds the instructions: which lane does what, and where its result goes. The instructions themselves are
/// tested with the engine (`avx2_lanes.rs`).
#[cfg(test)]
mod tests {
    use super::{
        LANES, LAST_INDEX, MAX_CHAINS, eight_chains, eight_places, head_of_chain,
        longest_walks_first, write_chains, write_hashes,
    };
    use crate::address::{Address, AddressPrefix};
    use crate::engine::HashValue;

    /// Step counts that go round all the possible ones.
    fn step_counts(chain_count: usize) -> Vec<u8> {
        (0..=LAST_INDEX).cycle().skip(5).take(chain_count).collect()
    }

    /// The groups of a list take every place once, in order.
    #[test]
    fn passing_full_groups_take_the_places_that_follow_each_other() {
        assert_eq!(eight_places(0, 16), [0, 1, 2, 3, 4, 5, 6, 7]);
        assert_eq!(eight_places(8, 16), [8, 9, 10, 11, 12, 13, 14, 15]);
    }

    /// No lane ever reads after the end of the list: those left over do the last item again.
    #[test]
    fn breaking_a_group_that_is_not_full_never_goes_past_the_last_item() {
        for count in 1..=35 {
            for first in (0..count).step_by(LANES) {
                for (lane, place) in eight_places(first, count).into_iter().enumerate() {
                    let expected = if first + lane < count {
                        first + lane
                    } else {
                        count - 1
                    };
                    assert_eq!(place, expected, "{count} items from {first}");
                }
            }
        }
    }

    /// The hashes of the lanes left over are dropped, and a longer list keeps what comes after.
    #[test]
    fn neutral_only_the_outputs_of_the_group_are_written() {
        let hashes: [HashValue; LANES] = [
            [1; 16], [2; 16], [3; 16], [4; 16], [5; 16], [6; 16], [7; 16], [8; 16],
        ];
        let mut outputs = [[0xee; 16]; LANES + 2];
        write_hashes(&mut outputs[..3], 0, hashes);
        assert_eq!(outputs[..3], hashes[..3]);
        assert!(outputs[3..].iter().all(|output| *output == [0xee; 16]));
        write_hashes(&mut outputs, 0, hashes);
        assert_eq!(outputs[..LANES], hashes);
        assert_eq!(outputs[LANES..], [[0xee; 16]; 2]);
        write_hashes(&mut outputs, LANES, hashes);
        assert_eq!(outputs[..LANES], hashes);
        assert_eq!(outputs[LANES..], hashes[..2]);
    }

    /// Sorted, then written back: each chain finds its own place again, whatever the number of chains.
    #[test]
    fn inverse_the_chains_sorted_by_length_come_back_to_their_places() {
        for chain_count in 1..=MAX_CHAINS {
            let (sorted, sorted_count) = longest_walks_first(&step_counts(chain_count));
            assert_eq!(sorted_count, chain_count);
            let mut values = vec![[0xff; 16]; chain_count];
            for first in (0..sorted_count).step_by(LANES) {
                let chains = eight_chains(&sorted, first, sorted_count);
                let reached = chains.map(|chain| [u8::try_from(chain).unwrap(); 16]);
                write_chains(&mut values, chains, reached);
            }
            for (value, number) in values.iter().zip(0..) {
                assert_eq!(*value, [number; 16]);
            }
        }
    }

    /// The chains side by side walk about as far as each other, and the head of each is the start of its own address.
    #[test]
    fn derived_the_longest_walks_come_first_under_their_own_addresses() {
        let counts = step_counts(MAX_CHAINS);
        let (sorted, _) = longest_walks_first(&counts);
        assert!(sorted.is_sorted_by_key(|chain| LAST_INDEX - counts[*chain]));
        let tree = AddressPrefix {
            height: 3,
            index: 0x0102_0304_0506,
        };
        for (number, chain) in (0..MAX_CHAINS).zip(0..) {
            let address = Address::wots_tw_hash(tree, 0x1234_5678, chain);
            let head = head_of_chain(&Address::wots_tw_hash(tree, 0x1234_5678, 0), number);
            let bytes: Vec<u8> = head.iter().flat_map(|word| word.to_be_bytes()).collect();
            assert_eq!(bytes, address.as_bytes()[..bytes.len()]);
        }
    }
}
