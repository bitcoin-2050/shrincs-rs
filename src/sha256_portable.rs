// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The SHA-256 compression function of FIPS 180-4 (August 2015), in plain Rust.
//!
//! Written from the standard. It is the reference every faster engine is compared with, and the
//! engine of every processor and of every build without another one. Section numbers refer to
//! FIPS 180-4.
//!
//! The 64 rounds are written as functions of whole arrays, always inlined: the compiler keeps every
//! word in a register, as if the rounds were written out.

#![expect(
    clippy::inline_always,
    reason = "a compression is one straight line of code: a call in it would spill its variables"
)]
#![expect(
    clippy::similar_names,
    reason = "the words of the schedule and of the hash value, numbered as FIPS 180-4 numbers them"
)]

use crate::params::SHA256_BLOCK_SIZE_BYTES;

/// Section 6.2: the hash value `H`, eight 32-bit words.
pub(crate) type Sha256State = [u32; STATE_WORDS];

/// Section 6.2: eight words in the hash value.
pub(crate) const STATE_WORDS: usize = 8;
/// Section 3.1: SHA-256 works on 32-bit words.
pub(crate) const WORD_SIZE_BYTES: usize = 4;
/// Section 6.2.2: 64 rounds per block.
const ROUNDS_PER_BLOCK: usize = 64;
/// Section 6.2.2, step 1: a block gives the first 16 words of the schedule.
pub(crate) const BLOCK_WORDS: usize = SHA256_BLOCK_SIZE_BYTES / WORD_SIZE_BYTES;

/// Section 5.3.3: the initial hash value.
pub(crate) const INITIAL_STATE: Sha256State = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// Section 4.2.2: the first 32 bits of the fractional parts of the cube roots of the
/// first 64 primes.
pub(crate) const ROUND_CONSTANTS: [u32; ROUNDS_PER_BLOCK] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// The words `W_t` of sixteen rounds, in a ring: a block gives the first sixteen, and each next sixteen
/// replace them.
type ScheduleRing = [u32; BLOCK_WORDS];

/// One round (section 6.2.2, step 3), `K_t + W_t` given: the next `e`, then the next `a`. The other six
/// variables only change name, so the caller renames them instead of moving values.
#[inline(always)]
fn round(working: Sha256State, constant_plus_word: u32) -> (u32, u32) {
    let [
        word_a,
        word_b,
        word_c,
        word_d,
        word_e,
        word_f,
        word_g,
        word_h,
    ] = working;
    let temporary_one = word_h
        .wrapping_add(big_sigma_one(word_e))
        .wrapping_add(choose(word_e, word_f, word_g))
        .wrapping_add(constant_plus_word);
    let temporary_two = big_sigma_zero(word_a).wrapping_add(majority(word_a, word_b, word_c));
    (
        word_d.wrapping_add(temporary_one),
        temporary_one.wrapping_add(temporary_two),
    )
}

/// Eight rounds from round `first`, on the eight words of the schedule for them: after eight, every
/// variable is back in its place.
#[expect(
    clippy::indexing_slicing,
    reason = "every caller gives a constant `first` of at most 56, of 64 constants"
)]
#[expect(
    clippy::too_many_lines,
    reason = "eight rounds, one after the other: the formatter gives each variable its line"
)]
#[inline(always)]
fn eight_rounds(first: usize, words: [u32; 8], working: Sha256State) -> Sha256State {
    let [
        mut word_a,
        mut word_b,
        mut word_c,
        mut word_d,
        mut word_e,
        mut word_f,
        mut word_g,
        mut word_h,
    ] = working;
    let [
        word_0,
        word_1,
        word_2,
        word_3,
        word_4,
        word_5,
        word_6,
        word_7,
    ] = words;
    (word_d, word_h) = round(
        [
            word_a, word_b, word_c, word_d, word_e, word_f, word_g, word_h,
        ],
        word_0.wrapping_add(ROUND_CONSTANTS[first]),
    );
    (word_c, word_g) = round(
        [
            word_h, word_a, word_b, word_c, word_d, word_e, word_f, word_g,
        ],
        word_1.wrapping_add(ROUND_CONSTANTS[first + 1]),
    );
    (word_b, word_f) = round(
        [
            word_g, word_h, word_a, word_b, word_c, word_d, word_e, word_f,
        ],
        word_2.wrapping_add(ROUND_CONSTANTS[first + 2]),
    );
    (word_a, word_e) = round(
        [
            word_f, word_g, word_h, word_a, word_b, word_c, word_d, word_e,
        ],
        word_3.wrapping_add(ROUND_CONSTANTS[first + 3]),
    );
    (word_h, word_d) = round(
        [
            word_e, word_f, word_g, word_h, word_a, word_b, word_c, word_d,
        ],
        word_4.wrapping_add(ROUND_CONSTANTS[first + 4]),
    );
    (word_g, word_c) = round(
        [
            word_d, word_e, word_f, word_g, word_h, word_a, word_b, word_c,
        ],
        word_5.wrapping_add(ROUND_CONSTANTS[first + 5]),
    );
    (word_f, word_b) = round(
        [
            word_c, word_d, word_e, word_f, word_g, word_h, word_a, word_b,
        ],
        word_6.wrapping_add(ROUND_CONSTANTS[first + 6]),
    );
    (word_e, word_a) = round(
        [
            word_b, word_c, word_d, word_e, word_f, word_g, word_h, word_a,
        ],
        word_7.wrapping_add(ROUND_CONSTANTS[first + 7]),
    );
    [
        word_a, word_b, word_c, word_d, word_e, word_f, word_g, word_h,
    ]
}

/// `W_t` from the four words it depends on (section 6.2.2, step 1).
#[inline(always)]
fn next_word(sixteen_back: u32, fifteen_back: u32, seven_back: u32, two_back: u32) -> u32 {
    small_sigma_one(two_back)
        .wrapping_add(seven_back)
        .wrapping_add(small_sigma_zero(fifteen_back))
        .wrapping_add(sixteen_back)
}

/// The next sixteen words of the schedule, from the sixteen before them.
#[inline(always)]
fn next_sixteen_words(ring: ScheduleRing) -> ScheduleRing {
    let [
        mut word_0,
        mut word_1,
        mut word_2,
        mut word_3,
        mut word_4,
        mut word_5,
        mut word_6,
        mut word_7,
        mut word_8,
        mut word_9,
        mut word_10,
        mut word_11,
        mut word_12,
        mut word_13,
        mut word_14,
        mut word_15,
    ] = ring;
    word_0 = next_word(word_0, word_1, word_9, word_14);
    word_1 = next_word(word_1, word_2, word_10, word_15);
    word_2 = next_word(word_2, word_3, word_11, word_0);
    word_3 = next_word(word_3, word_4, word_12, word_1);
    word_4 = next_word(word_4, word_5, word_13, word_2);
    word_5 = next_word(word_5, word_6, word_14, word_3);
    word_6 = next_word(word_6, word_7, word_15, word_4);
    word_7 = next_word(word_7, word_8, word_0, word_5);
    word_8 = next_word(word_8, word_9, word_1, word_6);
    word_9 = next_word(word_9, word_10, word_2, word_7);
    word_10 = next_word(word_10, word_11, word_3, word_8);
    word_11 = next_word(word_11, word_12, word_4, word_9);
    word_12 = next_word(word_12, word_13, word_5, word_10);
    word_13 = next_word(word_13, word_14, word_6, word_11);
    word_14 = next_word(word_14, word_15, word_7, word_12);
    word_15 = next_word(word_15, word_0, word_8, word_13);
    [
        word_0, word_1, word_2, word_3, word_4, word_5, word_6, word_7, word_8, word_9, word_10,
        word_11, word_12, word_13, word_14, word_15,
    ]
}

/// Sixteen rounds from round `first`, on the sixteen words of the ring.
#[inline(always)]
fn sixteen_rounds(first: usize, ring: ScheduleRing, working: Sha256State) -> Sha256State {
    let halfway = eight_rounds(first, first_half(ring), working);
    eight_rounds(first + 8, second_half(ring), halfway)
}

/// Section 6.2.2: compresses one block into `state`.
pub(crate) fn compress_block(state: &mut Sha256State, block: &[u8; SHA256_BLOCK_SIZE_BYTES]) {
    let mut ring = block_words(block);
    let mut working = sixteen_rounds(0, ring, *state);
    ring = next_sixteen_words(ring);
    working = sixteen_rounds(16, ring, working);
    ring = next_sixteen_words(ring);
    working = sixteen_rounds(32, ring, working);
    ring = next_sixteen_words(ring);
    working = sixteen_rounds(48, ring, working);
    *state = add_words(*state, working);
}

/// Two independent blocks into two states, their rounds side by side (eight of one, eight of the
/// other), so that a wide out-of-order processor runs both dependency chains at once.
pub(crate) fn compress_two_blocks(
    states: &mut [Sha256State; 2],
    blocks: &[[u8; SHA256_BLOCK_SIZE_BYTES]; 2],
) {
    let [first_state, second_state] = *states;
    let mut rings = [block_words(&blocks[0]), block_words(&blocks[1])];
    let mut working = [first_state, second_state];
    working = sixteen_rounds_of_both(0, rings, working);
    rings = [next_sixteen_words(rings[0]), next_sixteen_words(rings[1])];
    working = sixteen_rounds_of_both(16, rings, working);
    rings = [next_sixteen_words(rings[0]), next_sixteen_words(rings[1])];
    working = sixteen_rounds_of_both(32, rings, working);
    rings = [next_sixteen_words(rings[0]), next_sixteen_words(rings[1])];
    working = sixteen_rounds_of_both(48, rings, working);
    *states = [
        add_words(first_state, working[0]),
        add_words(second_state, working[1]),
    ];
}

/// Sixteen rounds of two blocks from round `first`, eight of one, then eight of the other.
#[inline(always)]
fn sixteen_rounds_of_both(
    first: usize,
    rings: [ScheduleRing; 2],
    working: [Sha256State; 2],
) -> [Sha256State; 2] {
    let halfway = [
        eight_rounds(first, first_half(rings[0]), working[0]),
        eight_rounds(first, first_half(rings[1]), working[1]),
    ];
    [
        eight_rounds(first + 8, second_half(rings[0]), halfway[0]),
        eight_rounds(first + 8, second_half(rings[1]), halfway[1]),
    ]
}

#[inline(always)]
fn first_half(ring: ScheduleRing) -> [u32; 8] {
    let [
        word_0,
        word_1,
        word_2,
        word_3,
        word_4,
        word_5,
        word_6,
        word_7,
        ..,
    ] = ring;
    [
        word_0, word_1, word_2, word_3, word_4, word_5, word_6, word_7,
    ]
}

#[inline(always)]
fn second_half(ring: ScheduleRing) -> [u32; 8] {
    let [
        ..,
        word_8,
        word_9,
        word_10,
        word_11,
        word_12,
        word_13,
        word_14,
        word_15,
    ] = ring;
    [
        word_8, word_9, word_10, word_11, word_12, word_13, word_14, word_15,
    ]
}

/// Section 6.2.2, step 4: the working variables added to the hash value.
fn add_words(state: Sha256State, working: Sha256State) -> Sha256State {
    let [
        state_0,
        state_1,
        state_2,
        state_3,
        state_4,
        state_5,
        state_6,
        state_7,
    ] = state;
    let [
        word_a,
        word_b,
        word_c,
        word_d,
        word_e,
        word_f,
        word_g,
        word_h,
    ] = working;
    [
        state_0.wrapping_add(word_a),
        state_1.wrapping_add(word_b),
        state_2.wrapping_add(word_c),
        state_3.wrapping_add(word_d),
        state_4.wrapping_add(word_e),
        state_5.wrapping_add(word_f),
        state_6.wrapping_add(word_g),
        state_7.wrapping_add(word_h),
    ]
}

/// The block's 16 big-endian words (section 3.1, item 2).
pub(crate) fn block_words(block: &[u8; SHA256_BLOCK_SIZE_BYTES]) -> ScheduleRing {
    [
        block_word(block, 0),
        block_word(block, 4),
        block_word(block, 8),
        block_word(block, 12),
        block_word(block, 16),
        block_word(block, 20),
        block_word(block, 24),
        block_word(block, 28),
        block_word(block, 32),
        block_word(block, 36),
        block_word(block, 40),
        block_word(block, 44),
        block_word(block, 48),
        block_word(block, 52),
        block_word(block, 56),
        block_word(block, 60),
    ]
}

/// The big-endian word that starts at `first_byte`.
#[expect(
    clippy::indexing_slicing,
    reason = "every caller gives a constant `first_byte` of at most 60, of 64 bytes"
)]
fn block_word(block: &[u8; SHA256_BLOCK_SIZE_BYTES], first_byte: usize) -> u32 {
    u32::from_be_bytes([
        block[first_byte],
        block[first_byte + 1],
        block[first_byte + 2],
        block[first_byte + 3],
    ])
}

/// Section 4.1.2, (4.2): `Ch`.
fn choose(word_e: u32, word_f: u32, word_g: u32) -> u32 {
    (word_e & word_f) ^ (!word_e & word_g)
}

/// Section 4.1.2, (4.3): `Maj`.
fn majority(word_a: u32, word_b: u32, word_c: u32) -> u32 {
    (word_a & word_b) ^ (word_a & word_c) ^ (word_b & word_c)
}

/// Section 4.1.2, (4.4): `Σ0`.
fn big_sigma_zero(word: u32) -> u32 {
    word.rotate_right(2) ^ word.rotate_right(13) ^ word.rotate_right(22)
}

/// Section 4.1.2, (4.5): `Σ1`.
fn big_sigma_one(word: u32) -> u32 {
    word.rotate_right(6) ^ word.rotate_right(11) ^ word.rotate_right(25)
}

/// Section 4.1.2, (4.6): `σ0`.
fn small_sigma_zero(word: u32) -> u32 {
    word.rotate_right(7) ^ word.rotate_right(18) ^ (word >> 3)
}

/// Section 4.1.2, (4.7): `σ1`.
fn small_sigma_one(word: u32) -> u32 {
    word.rotate_right(17) ^ word.rotate_right(19) ^ (word >> 10)
}
