// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! One hash of BIP 363 after another on the SHA-2 instructions of 64-bit ARM processors, their values in registers
//! from one to the next: `F`, `PRF`, `H` and `T`.
//!
//! Every hash waits for one unit of the processor, which takes two cycles for each `SHA256H` and `SHA256H2`: a
//! block of SHA-256 has 32 of them, while the plain vector units have little to do. A block takes 27 here:
//!
//! - the rounds 0 to 3 take the first 16 bytes of the address, the same for all the chains of a key and for all
//!   the nodes of a tree: they are done once ([`Head`]);
//! - the rounds 4 to 7 are done on plain vectors, four hashes at a time, one word of the four in each
//!   ([`rounds_4_to_7`]). The first two take two additions, since most of what goes into them is constant
//!   ([`Group`]);
//! - the last `SHA256H2` gives the half of the state that no 16-byte output shows.
//!
//! The loops go by index, and a list of references is read through a small function: the tools of the machine-checked
//! proofs read neither iterators nor such a list inside a loop.

#![expect(
    clippy::indexing_slicing,
    reason = "every index is a constant, or a lane below the length of its arrays"
)]

use std::arch::aarch64::{vsha256h2q_u32, vsha256hq_u32, vsha256su0q_u32, vsha256su1q_u32};
use std::cmp::Ordering;

use crate::address::Address;
use crate::arm_vectors::{
    Halves, PADDING_START, WORDS_PER_VECTOR, Words, big_sigma_0, big_sigma_1, choose, halves_of,
    joined, last_three_halves, load_value, load_words, majority, padding_start, repeated,
    round_constant, round_constants, straddling, sum, transposed, whole_chunks, with_high_halves,
    words_apart, zero,
};
use crate::params::{ADDRESS_SIZE_BYTES, HASH_SIZE_BYTES, SHA256_BLOCK_SIZE_BYTES};
use crate::sha256_portable::Sha256State;

/// Hashes side by side: one for each word of a vector.
pub(crate) const LANES: usize = WORDS_PER_VECTOR;
/// Section 5.1.1: at least the byte `0x80` and the length in 8 bytes.
const MIN_PADDING_BYTES: usize = 9;
const BITS_PER_BYTE: usize = 8;

/// The state after the block of `pk_seed`: every hash starts from it.
#[derive(Clone, Copy)]
pub(crate) struct Start {
    abcd: Words,
    efgh: Words,
}

/// The first 16 bytes of an address, and the state after the four rounds that take them.
#[derive(Clone, Copy)]
pub(crate) struct Head {
    start: Start,
    words: Words,
    abcd: Words,
    efgh: Words,
}

/// Four hashes under one head: the word 4 of each, and what the rounds 4 and 5 make of it. One word of the four
/// hashes in each vector.
#[derive(Clone, Copy)]
pub(crate) struct Group {
    word_4: Words,
    a_after_4: Words,
    e_after_4: Words,
    /// With the word 5 added, `a` and `e` after the round 5.
    a_after_5_without_word: Words,
    e_after_5_without_word: Words,
}

/// One hash under way: its state, and the sixteen words of its message that the next rounds take.
#[derive(Clone, Copy)]
struct Lane {
    abcd: Words,
    efgh: Words,
    words: [Words; WORDS_PER_VECTOR],
}

impl Start {
    #[target_feature(enable = "sha2")]
    #[inline]
    pub(crate) fn load(state: &Sha256State) -> Start {
        let halves = whole_chunks::<u32, WORDS_PER_VECTOR>(state);
        Start {
            abcd: load_words(halves[0]),
            efgh: load_words(halves[1]),
        }
    }

    /// The rounds 0 to 3 of every hash whose address begins as `address`.
    #[target_feature(enable = "sha2")]
    #[inline]
    pub(crate) fn head(self, address: &Address) -> Head {
        let words = first_words(address);
        let round_input = sum(words, round_constants(0));
        Head {
            start: self,
            words,
            abcd: vsha256hq_u32(self.abcd, self.efgh, round_input),
            efgh: vsha256h2q_u32(self.efgh, self.abcd, round_input),
        }
    }

    /// The hashes of four blocks that are the same up to the word 12, which `words_12` adds to: from the round 12 on.
    #[target_feature(enable = "sha2")]
    #[inline]
    pub(crate) fn hash_from_round_12(
        self,
        before: &BeforeRound12,
        words_12: [u32; LANES],
    ) -> [Words; LANES] {
        let mut lanes = [before.lane; LANES];
        let mut number = 0;
        while number < LANES {
            let lane = &mut lanes[number];
            lane.words[3] = sum(lane.words[3], load_words([words_12[number], 0, 0, 0]));
            lane.extend_words::<0>();
            lane.extend_words::<1>();
            lane.extend_words::<2>();
            number += 1;
        }
        extending_rounds::<LANES, 3>(&mut lanes, 3);
        self.finish_from_round_16(lanes)
    }

    /// The rounds 0 to 11 of a block, given as its four quarters.
    #[target_feature(enable = "sha2")]
    #[inline]
    pub(crate) fn before_round_12(self, words: [Words; WORDS_PER_VECTOR]) -> BeforeRound12 {
        let mut lane = Lane {
            abcd: self.abcd,
            efgh: self.efgh,
            words,
        };
        lane.four_rounds::<0>(round_constants(0));
        lane.four_rounds::<1>(round_constants(1));
        lane.four_rounds::<2>(round_constants(2));
        BeforeRound12 { lane }
    }

    /// The hashes of whole blocks, given as their four quarters.
    #[target_feature(enable = "sha2")]
    #[inline]
    pub(crate) fn hash_whole_blocks<const COUNT: usize>(
        self,
        blocks: [[Words; WORDS_PER_VECTOR]; COUNT],
    ) -> [Words; COUNT] {
        let mut lanes = [Lane {
            abcd: self.abcd,
            efgh: self.efgh,
            words: [zero(); WORDS_PER_VECTOR],
        }; COUNT];
        let mut lane = 0;
        while lane < COUNT {
            lanes[lane].words = blocks[lane];
            lane += 1;
        }
        sixteen_extending_rounds(&mut lanes, 0);
        self.finish_from_round_16(lanes)
    }

    /// The rounds 4 to 63 of `lanes`, whose words are the sixteen of the block.
    #[target_feature(enable = "sha2")]
    #[inline]
    fn finish_from_round_4<const COUNT: usize>(self, mut lanes: [Lane; COUNT]) -> [Words; COUNT] {
        let mut lane = 0;
        while lane < COUNT {
            lanes[lane].extend_words::<0>();
            lane += 1;
        }
        extending_rounds::<COUNT, 1>(&mut lanes, 1);
        self.finish_from_round_8(lanes)
    }

    #[target_feature(enable = "sha2")]
    #[inline]
    fn finish_from_round_8<const COUNT: usize>(self, mut lanes: [Lane; COUNT]) -> [Words; COUNT] {
        extending_rounds::<COUNT, 2>(&mut lanes, 2);
        extending_rounds::<COUNT, 3>(&mut lanes, 3);
        self.finish_from_round_16(lanes)
    }

    /// The rounds 16 to 63, then the first half of the state added to that of the start: 16 bytes of output.
    #[target_feature(enable = "sha2")]
    #[inline]
    fn finish_from_round_16<const COUNT: usize>(self, mut lanes: [Lane; COUNT]) -> [Words; COUNT] {
        sixteen_extending_rounds(&mut lanes, 4);
        sixteen_extending_rounds(&mut lanes, 8);
        last_rounds::<COUNT, 0>(&mut lanes, 12);
        last_rounds::<COUNT, 1>(&mut lanes, 13);
        last_rounds::<COUNT, 2>(&mut lanes, 14);
        let constants = round_constants(15);
        let mut outputs = [zero(); COUNT];
        let mut lane = 0;
        while lane < COUNT {
            let Lane { abcd, efgh, words } = lanes[lane];
            let round_input = sum(words[3], constants);
            outputs[lane] = sum(vsha256hq_u32(abcd, efgh, round_input), self.abcd);
            lane += 1;
        }
        outputs
    }

    /// `T` on `COUNT` lists of values of one length, side by side: messages of several blocks.
    #[target_feature(enable = "sha2")]
    #[inline]
    pub(crate) fn compress_values<const COUNT: usize>(
        self,
        addresses: [&Address; COUNT],
        lists: [&[Words]; COUNT],
    ) -> [Words; COUNT] {
        let value_count = values_in_each(lists);
        let length = length_words(ADDRESS_SIZE_BYTES + HASH_SIZE_BYTES * value_count);
        let block_count = blocks_of_values(value_count);
        let mut lanes = [Lane {
            abcd: self.abcd,
            efgh: self.efgh,
            words: [zero(); WORDS_PER_VECTOR],
        }; COUNT];
        let mut messages = starts_of_messages(addresses);
        let mut block = 0;
        while block < block_count {
            let states_before = lanes;
            load_next_blocks(&mut lanes, &mut messages, addresses, lists);
            end_messages(&mut lanes, length, block_count - block - 1);
            sixteen_extending_rounds(&mut lanes, 0);
            sixteen_extending_rounds(&mut lanes, 4);
            sixteen_extending_rounds(&mut lanes, 8);
            last_rounds::<COUNT, 0>(&mut lanes, 12);
            last_rounds::<COUNT, 1>(&mut lanes, 13);
            last_rounds::<COUNT, 2>(&mut lanes, 14);
            last_rounds::<COUNT, 3>(&mut lanes, 15);
            add_states(&mut lanes, states_before);
            block += 1;
        }
        first_halves(lanes)
    }
}

impl Head {
    /// `F` or `PRF` on four values. The high half of each word of `index_words` ends the address of one.
    #[target_feature(enable = "sha2")]
    #[inline]
    pub(crate) fn hash_four_values(
        &self,
        group: &Group,
        index_words: Words,
        values: [Words; LANES],
    ) -> [Words; LANES] {
        let value = transposed(values);
        let words_5_to_7 = [
            with_high_halves(index_words, value[0]),
            straddling(value[0], value[1]),
            straddling(value[1], value[2]),
        ];
        let words_8_to_11 = transposed([
            straddling(value[2], value[3]),
            straddling(value[3], repeated(PADDING_START << 16)),
            zero(),
            zero(),
        ]);
        let words_12_to_15 = length_words(ADDRESS_SIZE_BYTES + HASH_SIZE_BYTES);
        self.finish_four(group, words_5_to_7, words_8_to_11, [words_12_to_15; LANES])
    }

    /// `H` on four pairs of children, given as the left ones and the right ones.
    #[target_feature(enable = "sha2")]
    #[inline]
    pub(crate) fn hash_four_pairs(
        &self,
        group: &Group,
        index_words: Words,
        [lefts, rights]: [[Words; LANES]; 2],
    ) -> [Words; LANES] {
        let left = transposed(lefts);
        let right = transposed(rights);
        let words_5_to_7 = [
            with_high_halves(index_words, left[0]),
            straddling(left[0], left[1]),
            straddling(left[1], left[2]),
        ];
        let words_8_to_11 = transposed([
            straddling(left[2], left[3]),
            straddling(left[3], right[0]),
            straddling(right[0], right[1]),
            straddling(right[1], right[2]),
        ]);
        let words_12_to_15 = transposed([
            straddling(right[2], right[3]),
            straddling(right[3], repeated(PADDING_START << 16)),
            zero(),
            repeated(length_in_bits(ADDRESS_SIZE_BYTES + 2 * HASH_SIZE_BYTES)),
        ]);
        self.finish_four(group, words_5_to_7, words_8_to_11, words_12_to_15)
    }

    /// Four hashes from the round 4 on. `words_5_to_7` holds one word of the four in each vector, and the others four
    /// words of one hash.
    #[target_feature(enable = "sha2")]
    #[inline]
    fn finish_four(
        &self,
        group: &Group,
        words_5_to_7: [Words; 3],
        words_8_to_11: [Words; LANES],
        words_12_to_15: [Words; LANES],
    ) -> [Words; LANES] {
        let [word_5, word_6, word_7] = words_5_to_7;
        let words_4_to_7 = transposed([group.word_4, word_5, word_6, word_7]);
        let [abcd, efgh] = rounds_4_to_7(self, group, words_5_to_7);
        let mut lanes = [Lane::after(self); LANES];
        let mut lane = 0;
        while lane < LANES {
            lanes[lane] = Lane {
                abcd: abcd[lane],
                efgh: efgh[lane],
                words: [
                    self.words,
                    words_4_to_7[lane],
                    words_8_to_11[lane],
                    words_12_to_15[lane],
                ],
            };
            lanes[lane].extend_words::<0>();
            lanes[lane].extend_words::<1>();
            lane += 1;
        }
        self.start.finish_from_round_8(lanes)
    }

    /// `F` on fewer values than a group. `ends` holds the last three halves of each address.
    #[target_feature(enable = "sha2")]
    #[inline]
    pub(crate) fn hash_values<const COUNT: usize>(
        &self,
        ends: [Halves; COUNT],
        values: [Words; COUNT],
    ) -> [Words; COUNT] {
        let words_12_to_15 = length_words(ADDRESS_SIZE_BYTES + HASH_SIZE_BYTES);
        let mut lanes = [Lane::after(self); COUNT];
        let mut lane = 0;
        while lane < COUNT {
            let value = halves_of(values[lane]);
            let words_4_to_7 = joined(ends[lane], value);
            let words_8_to_11 = joined(value, padding_start());
            lanes[lane].words = [self.words, words_4_to_7, words_8_to_11, words_12_to_15];
            lane += 1;
        }
        self.start.finish_from_round_4(lanes)
    }

    /// `H` on fewer pairs than a group.
    #[target_feature(enable = "sha2")]
    #[inline]
    pub(crate) fn hash_pairs<const COUNT: usize>(
        &self,
        ends: [Halves; COUNT],
        pairs: [[Words; 2]; COUNT],
    ) -> [Words; COUNT] {
        let length = length_words(ADDRESS_SIZE_BYTES + 2 * HASH_SIZE_BYTES);
        let mut lanes = [Lane::after(self); COUNT];
        let mut lane = 0;
        while lane < COUNT {
            let [left, right] = [halves_of(pairs[lane][0]), halves_of(pairs[lane][1])];
            let words_4_to_7 = joined(ends[lane], left);
            let words_8_to_11 = joined(left, right);
            let words_12_to_15 = sum(joined(right, padding_start()), length);
            lanes[lane].words = [self.words, words_4_to_7, words_8_to_11, words_12_to_15];
            lane += 1;
        }
        self.start.finish_from_round_4(lanes)
    }
}

/// A block whose rounds 0 to 11 are done.
#[derive(Clone, Copy)]
pub(crate) struct BeforeRound12 {
    lane: Lane,
}

impl Group {
    /// The rounds 4 and 5 of four hashes under `head`, as far as they go without the word 5.
    #[target_feature(enable = "sha2")]
    #[inline]
    #[expect(
        clippy::min_ident_chars,
        clippy::many_single_char_names,
        reason = "the names of FIPS 180-4, section 6.2.2"
    )]
    pub(crate) fn new(head: &Head, word_4: Words) -> Group {
        let [a, b, c, d] = words_apart(head.abcd);
        let [e, f, g, h] = words_apart(head.efgh);
        let added_in_4 = sum(
            sum(sum(h, big_sigma_1(e)), choose(e, f, g)),
            sum(round_constant(4), word_4),
        );
        let a_after_4 = sum(added_in_4, sum(big_sigma_0(a), majority(a, b, c)));
        let e_after_4 = sum(d, added_in_4);
        let added_in_5 = sum(
            sum(g, big_sigma_1(e_after_4)),
            sum(choose(e_after_4, e, f), round_constant(5)),
        );
        let only_in_a = sum(big_sigma_0(a_after_4), majority(a_after_4, a, b));
        Group {
            word_4,
            a_after_4,
            e_after_4,
            a_after_5_without_word: sum(added_in_5, only_in_a),
            e_after_5_without_word: sum(c, added_in_5),
        }
    }
}

/// The rounds 4 to 7 of four hashes on plain vectors: `a b c d` of each after them, then `e f g h`.
#[target_feature(enable = "sha2")]
#[inline]
#[expect(
    clippy::min_ident_chars,
    reason = "the names of FIPS 180-4, section 6.2.2"
)]
fn rounds_4_to_7(
    head: &Head,
    group: &Group,
    [word_5, word_6, word_7]: [Words; 3],
) -> [[Words; LANES]; 2] {
    let [a, b, _, _] = words_apart(head.abcd);
    let [e, f, _, _] = words_apart(head.efgh);
    let (a_4, e_4) = (group.a_after_4, group.e_after_4);
    let a_5 = sum(group.a_after_5_without_word, word_5);
    let e_5 = sum(group.e_after_5_without_word, word_5);
    let added_in_6 = sum(
        sum(sum(f, round_constant(6)), word_6),
        sum(choose(e_5, e_4, e), big_sigma_1(e_5)),
    );
    let a_6 = sum(added_in_6, sum(majority(a_5, a_4, a), big_sigma_0(a_5)));
    let e_6 = sum(b, added_in_6);
    let added_in_7 = sum(
        sum(sum(e, round_constant(7)), word_7),
        sum(choose(e_6, e_5, e_4), big_sigma_1(e_6)),
    );
    let a_7 = sum(added_in_7, sum(majority(a_6, a_5, a_4), big_sigma_0(a_6)));
    let e_7 = sum(a, added_in_7);
    [
        transposed([a_7, a_6, a_5, a_4]),
        transposed([e_7, e_6, e_5, e_4]),
    ]
}

impl Lane {
    /// A hash under `head`, its words still to come.
    #[target_feature(enable = "sha2")]
    #[inline]
    fn after(head: &Head) -> Lane {
        Lane {
            abcd: head.abcd,
            efgh: head.efgh,
            words: [zero(); WORDS_PER_VECTOR],
        }
    }

    /// Four rounds on the words at `PLACE`. `SHA256H2` needs the `abcd` from before them.
    #[target_feature(enable = "sha2")]
    #[inline]
    fn four_rounds<const PLACE: usize>(&mut self, constants: Words) {
        let round_input = sum(self.words[PLACE], constants);
        let abcd = vsha256hq_u32(self.abcd, self.efgh, round_input);
        self.efgh = vsha256h2q_u32(self.efgh, self.abcd, round_input);
        self.abcd = abcd;
    }

    /// Replaces the words at `PLACE`, the oldest four, by the next four: `SHA256SU0` adds `σ0`, `SHA256SU1` adds
    /// `W_t-7` and `σ1`. The place is known when the crate is compiled, so no register moves.
    #[target_feature(enable = "sha2")]
    #[inline]
    fn extend_words<const PLACE: usize>(&mut self) {
        let second = self.words[(PLACE + 1) % WORDS_PER_VECTOR];
        let third = self.words[(PLACE + 2) % WORDS_PER_VECTOR];
        let fourth = self.words[(PLACE + 3) % WORDS_PER_VECTOR];
        let with_sigma_zero = vsha256su0q_u32(self.words[PLACE], second);
        self.words[PLACE] = vsha256su1q_u32(with_sigma_zero, third, fourth);
    }
}

/// Four rounds of every lane on its words at `PLACE`, which the next four words then replace.
#[target_feature(enable = "sha2")]
#[inline]
fn extending_rounds<const COUNT: usize, const PLACE: usize>(
    lanes: &mut [Lane; COUNT],
    group_of_rounds: usize,
) {
    let constants = round_constants(group_of_rounds);
    let mut lane = 0;
    while lane < COUNT {
        lanes[lane].four_rounds::<PLACE>(constants);
        lanes[lane].extend_words::<PLACE>();
        lane += 1;
    }
}

#[target_feature(enable = "sha2")]
#[inline]
fn sixteen_extending_rounds<const COUNT: usize>(lanes: &mut [Lane; COUNT], first_group: usize) {
    extending_rounds::<COUNT, 0>(lanes, first_group);
    extending_rounds::<COUNT, 1>(lanes, first_group + 1);
    extending_rounds::<COUNT, 2>(lanes, first_group + 2);
    extending_rounds::<COUNT, 3>(lanes, first_group + 3);
}

/// Four rounds of every lane, when no more words are needed after its last sixteen.
#[target_feature(enable = "sha2")]
#[inline]
fn last_rounds<const COUNT: usize, const PLACE: usize>(
    lanes: &mut [Lane; COUNT],
    group_of_rounds: usize,
) {
    let constants = round_constants(group_of_rounds);
    let mut lane = 0;
    while lane < COUNT {
        lanes[lane].four_rounds::<PLACE>(constants);
        lane += 1;
    }
}

/// The length of the lists, which is the same.
#[inline]
fn values_in_each<const COUNT: usize>(lists: [&[Words]; COUNT]) -> usize {
    lists[0].len()
}

/// The next block of the message of each lane into its words.
#[target_feature(enable = "sha2")]
#[inline]
fn load_next_blocks<const COUNT: usize>(
    lanes: &mut [Lane; COUNT],
    messages: &mut [MessageOfValues; COUNT],
    addresses: [&Address; COUNT],
    lists: [&[Words]; COUNT],
) {
    let mut lane = 0;
    while lane < COUNT {
        lanes[lane].words = next_block_of(&mut messages[lane], &addresses, &lists, lane);
        lane += 1;
    }
}

/// The next block of the message of `lane`.
#[target_feature(enable = "sha2")]
#[inline]
fn next_block_of<const COUNT: usize>(
    message: &mut MessageOfValues,
    addresses: &[&Address; COUNT],
    lists: &[&[Words]; COUNT],
    lane: usize,
) -> [Words; WORDS_PER_VECTOR] {
    message.next_block(addresses[lane], lists[lane])
}

/// Adds the length of the messages, which ends their last block, when no block is left after this one.
#[target_feature(enable = "sha2")]
#[inline]
fn end_messages<const COUNT: usize>(lanes: &mut [Lane; COUNT], length: Words, blocks_left: usize) {
    if blocks_left > 0 {
        return;
    }
    let mut lane = 0;
    while lane < COUNT {
        lanes[lane].words[3] = sum(lanes[lane].words[3], length);
        lane += 1;
    }
}

/// Section 6.2.2, step 4: the state from before the block, added to that after its rounds.
#[target_feature(enable = "sha2")]
#[inline]
fn add_states<const COUNT: usize>(lanes: &mut [Lane; COUNT], states_before: [Lane; COUNT]) {
    let mut lane = 0;
    while lane < COUNT {
        lanes[lane].abcd = sum(lanes[lane].abcd, states_before[lane].abcd);
        lanes[lane].efgh = sum(lanes[lane].efgh, states_before[lane].efgh);
        lane += 1;
    }
}

/// The first 16 bytes of the state of each lane.
#[target_feature(enable = "sha2")]
#[inline]
fn first_halves<const COUNT: usize>(lanes: [Lane; COUNT]) -> [Words; COUNT] {
    let mut outputs = [zero(); COUNT];
    let mut lane = 0;
    while lane < COUNT {
        outputs[lane] = lanes[lane].abcd;
        lane += 1;
    }
    outputs
}

/// How far the message of `T` after the block of `pk_seed` is given, a block at a time: an address, values, the
/// padding.
#[derive(Clone, Copy)]
struct MessageOfValues {
    /// The piece that the last words given end in.
    last_piece: Halves,
    /// Vectors of words already given.
    given: usize,
}

/// Nothing given yet of the message of each address.
#[target_feature(enable = "sha2")]
#[inline]
fn starts_of_messages<const COUNT: usize>(
    addresses: [&Address; COUNT],
) -> [MessageOfValues; COUNT] {
    let mut messages = [MessageOfValues {
        last_piece: padding_start(),
        given: 0,
    }; COUNT];
    let mut lane = 0;
    while lane < COUNT {
        messages[lane].last_piece = end_of_address_of(&addresses, lane);
        lane += 1;
    }
    messages
}

/// How the address of `lane` ends.
#[target_feature(enable = "sha2")]
#[inline]
fn end_of_address_of<const COUNT: usize>(addresses: &[&Address; COUNT], lane: usize) -> Halves {
    end_of_address(addresses[lane])
}

impl MessageOfValues {
    #[target_feature(enable = "sha2")]
    #[inline]
    fn next_block(&mut self, address: &Address, values: &[Words]) -> [Words; WORDS_PER_VECTOR] {
        let mut words = [zero(); WORDS_PER_VECTOR];
        let mut place = 0;
        while place < WORDS_PER_VECTOR {
            words[place] = self.next_words(address, values);
            place += 1;
        }
        words
    }

    #[target_feature(enable = "sha2")]
    #[inline]
    fn next_words(&mut self, address: &Address, values: &[Words]) -> Words {
        self.given += 1;
        if self.given == 1 {
            return first_words(address);
        }
        let place = self.given - 2;
        let piece = match place.cmp(&values.len()) {
            Ordering::Less => halves_of(values[place]),
            Ordering::Equal => padding_start(),
            Ordering::Greater => halves_of(zero()),
        };
        let words = joined(self.last_piece, piece);
        self.last_piece = piece;
        words
    }
}

#[target_feature(enable = "sha2")]
#[inline]
fn first_words(hash_address: &Address) -> Words {
    load_value(&whole_chunks::<u8, HASH_SIZE_BYTES>(hash_address.as_bytes())[0])
}

#[target_feature(enable = "sha2")]
#[inline]
fn end_of_address(hash_address: &Address) -> Halves {
    let bytes = hash_address.as_bytes();
    last_three_halves(
        u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]),
        u32::from_be_bytes([bytes[20], bytes[21], 0, 0]),
    )
}

/// The blocks that `T` takes for `value_count` values, after that of `pk_seed`.
pub(crate) fn blocks_of_values(value_count: usize) -> usize {
    (ADDRESS_SIZE_BYTES + HASH_SIZE_BYTES * value_count + MIN_PADDING_BYTES)
        .div_ceil(SHA256_BLOCK_SIZE_BYTES)
}

/// The length in bits of a message of `tail_bytes` after the block of `pk_seed`.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a message of 11 blocks at most"
)]
fn length_in_bits(tail_bytes: usize) -> u32 {
    ((SHA256_BLOCK_SIZE_BYTES + tail_bytes) * BITS_PER_BYTE) as u32
}

/// The same, as the last four words of the message.
#[target_feature(enable = "sha2")]
#[inline]
fn length_words(tail_bytes: usize) -> Words {
    load_words([0, 0, 0, length_in_bits(tail_bytes)])
}
