// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Eight hashes of BIP 363 at once on AVX2, their values in vectors from one to the next: `F`, `PRF`, `H`, `H_grind`
//! and `T`.
//!
//! A step of a chain is one block, and most of it does not change from one step to the next:
//!
//! - the rounds 0 to 4 take the address up to the number of the chain: they are done once for a [`Group`], and so is
//!   what the schedule makes of these five words;
//! - after the value come the padding and the length, the same for every hash: the compiler folds what the schedule
//!   makes of them;
//! - the last round gives only the half of the state that a 16-byte output shows.
//!
//! The loops go by index: the tools of the machine-checked proofs do not read iterators.

#![expect(
    clippy::indexing_slicing,
    reason = "every index is a constant below the length of its array"
)]

use crate::avx2_vectors::{
    Values, WORDS_PER_VALUE, Words, big_sigma_0, big_sigma_1, choose, high_halves, majority,
    repeated, round_constant, small_sigma_0, small_sigma_1, straddling, sum, zero,
};
use crate::params::{ADDRESS_SIZE_BYTES, HASH_SIZE_BYTES, SHA256_BLOCK_SIZE_BYTES};
use crate::sha256_portable::{BLOCK_WORDS, STATE_WORDS, Sha256State};

/// `a` to `h` of eight hashes.
type State = [Words; STATE_WORDS];
/// The sixteen words of a block of eight messages, or the last sixteen of the schedule.
pub(crate) type BlockWords = [Words; BLOCK_WORDS];

/// The words of an address that come before the value: an address has 22 bytes, so half of the word 5 is its end.
pub(crate) const HEAD_WORDS: usize = 5;
/// The words of a block after them.
const TAIL_WORDS: usize = BLOCK_WORDS - HEAD_WORDS;
/// Of `H_grind`, the word that holds the counter.
const COUNTER_WORD: usize = 12;
/// The byte `0x80` that ends a message (section 5.1.1), then a zero, in the high half of a word.
pub(crate) const PADDING_START: u32 = 0x8000_0000;
const BITS_PER_BYTE: usize = 8;
/// Section 6.2.2, step 3.
const ROUND_COUNT: usize = 64;

/// The state after the block of `pk_seed`, from which every hash starts.
#[derive(Clone, Copy)]
pub(crate) struct Start {
    state: State,
}

/// Eight hashes whose addresses are known up to the index that ends them.
#[derive(Clone, Copy)]
pub(crate) struct Group {
    start: Start,
    after_round_4: State,
    word_4: Words,
    /// `W_t + σ0(W_t+1)`, which the word `t + 16` takes, for `t` from 0 to 3.
    parts_of_words_16_to_19: [Words; HEAD_WORDS - 1],
}

/// `H_grind` of one message, up to the word that holds the counter.
pub(crate) struct BeforeTheCounter {
    start: Start,
    after_round_11: State,
    words: BlockWords,
}

/// Runs the rounds whose places in `$words` are listed, the first of the sixteen being the round `$first`. Written
/// out: a loop would keep the state in memory.
macro_rules! run_rounds {
    ($state:ident, $words:ident, $first:expr, [$($place:literal)*]) => {
        $($state = next_state($state, sum($words[$place], round_constant($first + $place)));)*
    };
}

/// Replaces the words of `$words` whose places are listed by those that come sixteen later.
macro_rules! extend_words {
    ($words:ident, [$($place:literal)*]) => {
        $($words[$place] = next_word(
            sum($words[$place], small_sigma_0($words[($place + 1) % BLOCK_WORDS])),
            $words[($place + 9) % BLOCK_WORDS],
            $words[($place + 14) % BLOCK_WORDS],
        );)*
    };
}

/// One round (section 6.2.2, step 3), `K_t + W_t` given.
#[target_feature(enable = "avx2")]
#[inline]
#[expect(
    clippy::min_ident_chars,
    clippy::many_single_char_names,
    reason = "the names of FIPS 180-4, section 6.2.2"
)]
fn next_state([a, b, c, d, e, f, g, h]: State, constant_plus_word: Words) -> State {
    let added = sum(
        sum(sum(h, constant_plus_word), choose(e, f, g)),
        big_sigma_1(e),
    );
    let only_in_a = sum(majority(a, b, c), big_sigma_0(a));
    [sum(added, only_in_a), a, b, c, sum(d, added), e, f, g]
}

/// `W_t` (section 6.2.2, step 1), what comes from the words sixteen and fifteen back already added.
#[target_feature(enable = "avx2")]
#[inline]
fn next_word(sixteen_and_fifteen_back: Words, seven_back: Words, two_back: Words) -> Words {
    sum(
        sum(sixteen_and_fifteen_back, seven_back),
        small_sigma_1(two_back),
    )
}

/// The rounds 32 to 63, then the first half of the state added to that of the start: 16 bytes of output.
#[target_feature(enable = "avx2")]
#[inline]
fn finish_from_round_32(start: &Start, mut state: State, mut words: BlockWords) -> Values {
    let mut first = 2 * BLOCK_WORDS;
    while first < ROUND_COUNT {
        extend_words!(words, [0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15]);
        run_rounds!(state, words, first, [0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15]);
        first += BLOCK_WORDS;
    }
    first_half(add_states(state, start.state))
}

#[target_feature(enable = "avx2")]
#[inline]
fn first_half([first, second, third, fourth, ..]: State) -> Values {
    [first, second, third, fourth]
}

/// Section 6.2.2, step 4.
#[target_feature(enable = "avx2")]
#[inline]
fn add_states(mut state: State, before: State) -> State {
    let mut word = 0;
    while word < STATE_WORDS {
        state[word] = sum(state[word], before[word]);
        word += 1;
    }
    state
}

impl Start {
    #[target_feature(enable = "avx2")]
    #[inline]
    pub(crate) fn load(state: &Sha256State) -> Start {
        let mut words = [zero(); STATE_WORDS];
        let mut word = 0;
        while word < STATE_WORDS {
            words[word] = repeated(state[word]);
            word += 1;
        }
        Start { state: words }
    }

    /// The same after one more block of each of the eight messages.
    #[target_feature(enable = "avx2")]
    #[inline]
    pub(crate) fn after_blocks(self, mut words: BlockWords) -> Start {
        let mut state = self.state;
        run_rounds!(state, words, 0, [0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15]);
        let mut first = BLOCK_WORDS;
        while first < ROUND_COUNT {
            extend_words!(words, [0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15]);
            run_rounds!(state, words, first, [0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15]);
            first += BLOCK_WORDS;
        }
        Start {
            state: add_states(state, self.state),
        }
    }

    /// The hashes of eight messages that end here.
    #[target_feature(enable = "avx2")]
    #[inline]
    pub(crate) fn hashes(self) -> Values {
        first_half(self.state)
    }

    /// The rounds that come before the counter of `H_grind`, for a block whose counter is zero.
    #[target_feature(enable = "avx2")]
    pub(crate) fn before_the_counter(&self, words: &BlockWords) -> BeforeTheCounter {
        let mut state = self.state;
        run_rounds!(state, words, 0, [0 1 2 3 4 5 6 7 8 9 10 11]);
        BeforeTheCounter {
            start: *self,
            after_round_11: state,
            words: *words,
        }
    }
}

impl BeforeTheCounter {
    /// `H_grind` for eight counters.
    #[target_feature(enable = "avx2")]
    pub(crate) fn hash_counters(&self, counters: Words) -> Values {
        let mut state = self.after_round_11;
        let mut words = self.words;
        words[COUNTER_WORD] = sum(words[COUNTER_WORD], counters);
        run_rounds!(state, words, 0, [12 13 14 15]);
        extend_words!(words, [0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15]);
        run_rounds!(state, words, 16, [0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15]);
        finish_from_round_32(&self.start, state, words)
    }
}

impl Group {
    /// The hashes whose addresses begin with these words.
    #[target_feature(enable = "avx2")]
    pub(crate) fn new(start: &Start, head: [Words; HEAD_WORDS]) -> Group {
        let mut state = start.state;
        run_rounds!(state, head, 0, [0 1 2 3 4]);
        Group {
            start: *start,
            after_round_4: state,
            word_4: head[4],
            parts_of_words_16_to_19: [
                sum(head[0], small_sigma_0(head[1])),
                sum(head[1], small_sigma_0(head[2])),
                sum(head[2], small_sigma_0(head[3])),
                sum(head[3], small_sigma_0(head[4])),
            ],
        }
    }

    /// `F` or `PRF` on one value for each hash, `H` on two. The high half of each word of `index_words` ends an
    /// address; the low half is zero.
    #[target_feature(enable = "avx2")]
    pub(crate) fn hash<const VALUES: usize>(
        &self,
        index_words: Words,
        values: [Values; VALUES],
    ) -> Values {
        let tail = tail_words(index_words, values);
        let mut words = [zero(); BLOCK_WORDS];
        words[HEAD_WORDS..].copy_from_slice(&tail);
        let mut state = self.after_round_4;
        run_rounds!(state, words, 0, [5 6 7 8 9 10 11 12 13 14 15]);
        let [part_of_16, part_of_17, part_of_18, part_of_19] = self.parts_of_words_16_to_19;
        words[0] = next_word(part_of_16, words[9], words[14]);
        words[1] = next_word(part_of_17, words[10], words[15]);
        words[2] = next_word(part_of_18, words[11], words[0]);
        words[3] = next_word(part_of_19, words[12], words[1]);
        words[4] = self.word_4;
        extend_words!(words, [4 5 6 7 8 9 10 11 12 13 14 15]);
        run_rounds!(state, words, 16, [0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15]);
        finish_from_round_32(&self.start, state, words)
    }
}

/// The words 5 to 15 of a block of `VALUES` values: the end of the address, the values, the padding and the length.
#[target_feature(enable = "avx2")]
#[inline]
fn tail_words<const VALUES: usize>(
    index_words: Words,
    values: [Values; VALUES],
) -> [Words; TAIL_WORDS] {
    const { assert!(VALUES * WORDS_PER_VALUE + 2 <= TAIL_WORDS) };
    let mut tail = [zero(); TAIL_WORDS];
    // The end of the address, as the low half of a word that straddles two.
    let mut before = high_halves(index_words);
    let mut place = 0;
    while place < VALUES * WORDS_PER_VALUE {
        let word = values[place / WORDS_PER_VALUE][place % WORDS_PER_VALUE];
        tail[place] = straddling(before, word);
        before = word;
        place += 1;
    }
    tail[VALUES * WORDS_PER_VALUE] = straddling(before, repeated(PADDING_START));
    tail[TAIL_WORDS - 1] = repeated(length_in_bits(VALUES));
    tail
}

/// The length that ends the message of a hash of `value_count` values, the block of `pk_seed` included.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a message of at most 35 values, below 2**13 bits"
)]
pub(crate) const fn length_in_bits(value_count: usize) -> u32 {
    let message_bytes =
        SHA256_BLOCK_SIZE_BYTES + ADDRESS_SIZE_BYTES + value_count * HASH_SIZE_BYTES;
    (message_bytes * BITS_PER_BYTE) as u32
}
