// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The SHA-256 compression function of FIPS 180-4 (August 2015), in plain Rust.
//!
//! Written from the standard. It is the reference every faster engine is compared with, and the
//! engine of every target without the ARM SHA-2 instructions. Section numbers refer to
//! FIPS 180-4.

use crate::params::SHA256_BLOCK_SIZE_BYTES;

/// Section 6.2: the hash value `H`, eight 32-bit words.
pub(crate) type Sha256State = [u32; STATE_WORDS];

/// Section 6.2: eight words in the hash value.
pub(crate) const STATE_WORDS: usize = 8;
/// Section 3.1: SHA-256 works on 32-bit words.
const WORD_SIZE_BYTES: usize = 4;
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

/// One round (section 6.2.2, step 3) on eight named variables, `K_t + W_t` given: only
/// `d` (the next `e`) and `h` (the next `a`) are written. The caller names the variables
/// in their roles for this round, so the 64 rounds rename instead of moving values.
macro_rules! round {
    ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $constant_plus_word:expr) => {
        let temporary_one = $h
            .wrapping_add(big_sigma_one($e))
            .wrapping_add(choose($e, $f, $g))
            .wrapping_add($constant_plus_word);
        let temporary_two = big_sigma_zero($a).wrapping_add(majority($a, $b, $c));
        $d = $d.wrapping_add(temporary_one);
        $h = temporary_one.wrapping_add(temporary_two);
    };
}

/// Eight rounds from round `$first`, on the schedule words `$schedule_0` to `$schedule_7`, the roles
/// renamed one slot per round.
macro_rules! eight_rounds {
    ($first:expr, $schedule_0:ident, $schedule_1:ident, $schedule_2:ident, $schedule_3:ident, $schedule_4:ident, $schedule_5:ident, $schedule_6:ident, $schedule_7:ident,
     $a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident) => {
        round!(
            $a,
            $b,
            $c,
            $d,
            $e,
            $f,
            $g,
            $h,
            $schedule_0.wrapping_add(ROUND_CONSTANTS[$first])
        );
        round!(
            $h,
            $a,
            $b,
            $c,
            $d,
            $e,
            $f,
            $g,
            $schedule_1.wrapping_add(ROUND_CONSTANTS[$first + 1])
        );
        round!(
            $g,
            $h,
            $a,
            $b,
            $c,
            $d,
            $e,
            $f,
            $schedule_2.wrapping_add(ROUND_CONSTANTS[$first + 2])
        );
        round!(
            $f,
            $g,
            $h,
            $a,
            $b,
            $c,
            $d,
            $e,
            $schedule_3.wrapping_add(ROUND_CONSTANTS[$first + 3])
        );
        round!(
            $e,
            $f,
            $g,
            $h,
            $a,
            $b,
            $c,
            $d,
            $schedule_4.wrapping_add(ROUND_CONSTANTS[$first + 4])
        );
        round!(
            $d,
            $e,
            $f,
            $g,
            $h,
            $a,
            $b,
            $c,
            $schedule_5.wrapping_add(ROUND_CONSTANTS[$first + 5])
        );
        round!(
            $c,
            $d,
            $e,
            $f,
            $g,
            $h,
            $a,
            $b,
            $schedule_6.wrapping_add(ROUND_CONSTANTS[$first + 6])
        );
        round!(
            $b,
            $c,
            $d,
            $e,
            $f,
            $g,
            $h,
            $a,
            $schedule_7.wrapping_add(ROUND_CONSTANTS[$first + 7])
        );
    };
}

/// `W_t` replaces `W_t-16` in the 16-word ring (section 6.2.2, step 1): `$sixteen_back`
/// becomes `σ1(W_t-2) + W_t-7 + σ0(W_t-15) + W_t-16`.
macro_rules! extend {
    ($sixteen_back:ident, $fifteen_back:ident, $seven_back:ident, $two_back:ident) => {
        $sixteen_back = small_sigma_one($two_back)
            .wrapping_add($seven_back)
            .wrapping_add(small_sigma_zero($fifteen_back))
            .wrapping_add($sixteen_back);
    };
}

/// Sixteen schedule words computed in the ring, in order, before the rounds that use them.
macro_rules! extend_sixteen {
    ($schedule_0:ident, $schedule_1:ident, $schedule_2:ident, $schedule_3:ident, $schedule_4:ident, $schedule_5:ident, $schedule_6:ident, $schedule_7:ident,
     $schedule_8:ident, $schedule_9:ident, $schedule_10:ident, $schedule_11:ident, $schedule_12:ident, $schedule_13:ident, $schedule_14:ident, $schedule_15:ident) => {
        extend!($schedule_0, $schedule_1, $schedule_9, $schedule_14);
        extend!($schedule_1, $schedule_2, $schedule_10, $schedule_15);
        extend!($schedule_2, $schedule_3, $schedule_11, $schedule_0);
        extend!($schedule_3, $schedule_4, $schedule_12, $schedule_1);
        extend!($schedule_4, $schedule_5, $schedule_13, $schedule_2);
        extend!($schedule_5, $schedule_6, $schedule_14, $schedule_3);
        extend!($schedule_6, $schedule_7, $schedule_15, $schedule_4);
        extend!($schedule_7, $schedule_8, $schedule_0, $schedule_5);
        extend!($schedule_8, $schedule_9, $schedule_1, $schedule_6);
        extend!($schedule_9, $schedule_10, $schedule_2, $schedule_7);
        extend!($schedule_10, $schedule_11, $schedule_3, $schedule_8);
        extend!($schedule_11, $schedule_12, $schedule_4, $schedule_9);
        extend!($schedule_12, $schedule_13, $schedule_5, $schedule_10);
        extend!($schedule_13, $schedule_14, $schedule_6, $schedule_11);
        extend!($schedule_14, $schedule_15, $schedule_7, $schedule_12);
        extend!($schedule_15, $schedule_0, $schedule_8, $schedule_13);
    };
}

/// Two independent blocks into two states, the rounds of the two written side by side
/// (eight of one, eight of the other), so that a wide out-of-order processor runs both
/// dependency chains at once.
#[expect(
    clippy::similar_names,
    reason = "the sixteen schedule words of each block, numbered as FIPS 180-4 numbers them"
)]
#[expect(
    clippy::too_many_lines,
    reason = "the 64 rounds of FIPS 180-4 on two blocks, written out by macros"
)]
pub(crate) fn compress_two_blocks(
    states: &mut [Sha256State; 2],
    blocks: &[[u8; SHA256_BLOCK_SIZE_BYTES]; 2],
) {
    let [first_block, second_block] = blocks;
    let [
        mut first_word_0,
        mut first_word_1,
        mut first_word_2,
        mut first_word_3,
        mut first_word_4,
        mut first_word_5,
        mut first_word_6,
        mut first_word_7,
        mut first_word_8,
        mut first_word_9,
        mut first_word_10,
        mut first_word_11,
        mut first_word_12,
        mut first_word_13,
        mut first_word_14,
        mut first_word_15,
    ] = block_words(first_block);
    let [
        mut second_word_0,
        mut second_word_1,
        mut second_word_2,
        mut second_word_3,
        mut second_word_4,
        mut second_word_5,
        mut second_word_6,
        mut second_word_7,
        mut second_word_8,
        mut second_word_9,
        mut second_word_10,
        mut second_word_11,
        mut second_word_12,
        mut second_word_13,
        mut second_word_14,
        mut second_word_15,
    ] = block_words(second_block);
    let [first_state, second_state] = states;
    let [
        mut first_a,
        mut first_b,
        mut first_c,
        mut first_d,
        mut first_e,
        mut first_f,
        mut first_g,
        mut first_h,
    ] = *first_state;
    let [
        mut second_a,
        mut second_b,
        mut second_c,
        mut second_d,
        mut second_e,
        mut second_f,
        mut second_g,
        mut second_h,
    ] = *second_state;
    // Sixteen rounds of each block from round `$first`, on the schedule words in place.
    macro_rules! sixteen_rounds_of_both {
        ($first:literal) => {
            eight_rounds!(
                $first,
                first_word_0,
                first_word_1,
                first_word_2,
                first_word_3,
                first_word_4,
                first_word_5,
                first_word_6,
                first_word_7,
                first_a,
                first_b,
                first_c,
                first_d,
                first_e,
                first_f,
                first_g,
                first_h
            );
            eight_rounds!(
                $first,
                second_word_0,
                second_word_1,
                second_word_2,
                second_word_3,
                second_word_4,
                second_word_5,
                second_word_6,
                second_word_7,
                second_a,
                second_b,
                second_c,
                second_d,
                second_e,
                second_f,
                second_g,
                second_h
            );
            eight_rounds!(
                $first + 8,
                first_word_8,
                first_word_9,
                first_word_10,
                first_word_11,
                first_word_12,
                first_word_13,
                first_word_14,
                first_word_15,
                first_a,
                first_b,
                first_c,
                first_d,
                first_e,
                first_f,
                first_g,
                first_h
            );
            eight_rounds!(
                $first + 8,
                second_word_8,
                second_word_9,
                second_word_10,
                second_word_11,
                second_word_12,
                second_word_13,
                second_word_14,
                second_word_15,
                second_a,
                second_b,
                second_c,
                second_d,
                second_e,
                second_f,
                second_g,
                second_h
            );
        };
    }
    // The next sixteen schedule words of each block, in the rings.
    macro_rules! extend_both {
        () => {
            extend_sixteen!(
                first_word_0,
                first_word_1,
                first_word_2,
                first_word_3,
                first_word_4,
                first_word_5,
                first_word_6,
                first_word_7,
                first_word_8,
                first_word_9,
                first_word_10,
                first_word_11,
                first_word_12,
                first_word_13,
                first_word_14,
                first_word_15
            );
            extend_sixteen!(
                second_word_0,
                second_word_1,
                second_word_2,
                second_word_3,
                second_word_4,
                second_word_5,
                second_word_6,
                second_word_7,
                second_word_8,
                second_word_9,
                second_word_10,
                second_word_11,
                second_word_12,
                second_word_13,
                second_word_14,
                second_word_15
            );
        };
    }
    sixteen_rounds_of_both!(0);
    extend_both!();
    sixteen_rounds_of_both!(16);
    extend_both!();
    sixteen_rounds_of_both!(32);
    extend_both!();
    sixteen_rounds_of_both!(48);
    let first_working = [
        first_a, first_b, first_c, first_d, first_e, first_f, first_g, first_h,
    ];
    let second_working = [
        second_a, second_b, second_c, second_d, second_e, second_f, second_g, second_h,
    ];
    add_working(first_state, first_working);
    add_working(second_state, second_working);
}

fn add_working(state: &mut Sha256State, working: Sha256State) {
    for (state_word, working_word) in state.iter_mut().zip(working) {
        *state_word = state_word.wrapping_add(working_word);
    }
}

/// Section 6.2.2: compresses one block into `state`. The 64 rounds are written out
/// (macros above), the variables renamed instead of moved, and the schedule computed
/// sixteen words at a time in a ring of sixteen named words.
#[expect(
    clippy::too_many_lines,
    reason = "the 64 rounds of FIPS 180-4, written out by macros"
)]
#[expect(
    clippy::similar_names,
    reason = "the sixteen schedule words, numbered as FIPS 180-4 numbers them"
)]
pub(crate) fn compress_block(state: &mut Sha256State, block: &[u8; SHA256_BLOCK_SIZE_BYTES]) {
    let [
        mut schedule_0,
        mut schedule_1,
        mut schedule_2,
        mut schedule_3,
        mut schedule_4,
        mut schedule_5,
        mut schedule_6,
        mut schedule_7,
        mut schedule_8,
        mut schedule_9,
        mut schedule_10,
        mut schedule_11,
        mut schedule_12,
        mut schedule_13,
        mut schedule_14,
        mut schedule_15,
    ] = block_words(block);
    let [
        mut word_a,
        mut word_b,
        mut word_c,
        mut word_d,
        mut word_e,
        mut word_f,
        mut word_g,
        mut word_h,
    ] = *state;
    eight_rounds!(
        0, schedule_0, schedule_1, schedule_2, schedule_3, schedule_4, schedule_5, schedule_6,
        schedule_7, word_a, word_b, word_c, word_d, word_e, word_f, word_g, word_h
    );
    eight_rounds!(
        8,
        schedule_8,
        schedule_9,
        schedule_10,
        schedule_11,
        schedule_12,
        schedule_13,
        schedule_14,
        schedule_15,
        word_a,
        word_b,
        word_c,
        word_d,
        word_e,
        word_f,
        word_g,
        word_h
    );
    extend_sixteen!(
        schedule_0,
        schedule_1,
        schedule_2,
        schedule_3,
        schedule_4,
        schedule_5,
        schedule_6,
        schedule_7,
        schedule_8,
        schedule_9,
        schedule_10,
        schedule_11,
        schedule_12,
        schedule_13,
        schedule_14,
        schedule_15
    );
    eight_rounds!(
        16, schedule_0, schedule_1, schedule_2, schedule_3, schedule_4, schedule_5, schedule_6,
        schedule_7, word_a, word_b, word_c, word_d, word_e, word_f, word_g, word_h
    );
    eight_rounds!(
        24,
        schedule_8,
        schedule_9,
        schedule_10,
        schedule_11,
        schedule_12,
        schedule_13,
        schedule_14,
        schedule_15,
        word_a,
        word_b,
        word_c,
        word_d,
        word_e,
        word_f,
        word_g,
        word_h
    );
    extend_sixteen!(
        schedule_0,
        schedule_1,
        schedule_2,
        schedule_3,
        schedule_4,
        schedule_5,
        schedule_6,
        schedule_7,
        schedule_8,
        schedule_9,
        schedule_10,
        schedule_11,
        schedule_12,
        schedule_13,
        schedule_14,
        schedule_15
    );
    eight_rounds!(
        32, schedule_0, schedule_1, schedule_2, schedule_3, schedule_4, schedule_5, schedule_6,
        schedule_7, word_a, word_b, word_c, word_d, word_e, word_f, word_g, word_h
    );
    eight_rounds!(
        40,
        schedule_8,
        schedule_9,
        schedule_10,
        schedule_11,
        schedule_12,
        schedule_13,
        schedule_14,
        schedule_15,
        word_a,
        word_b,
        word_c,
        word_d,
        word_e,
        word_f,
        word_g,
        word_h
    );
    extend_sixteen!(
        schedule_0,
        schedule_1,
        schedule_2,
        schedule_3,
        schedule_4,
        schedule_5,
        schedule_6,
        schedule_7,
        schedule_8,
        schedule_9,
        schedule_10,
        schedule_11,
        schedule_12,
        schedule_13,
        schedule_14,
        schedule_15
    );
    eight_rounds!(
        48, schedule_0, schedule_1, schedule_2, schedule_3, schedule_4, schedule_5, schedule_6,
        schedule_7, word_a, word_b, word_c, word_d, word_e, word_f, word_g, word_h
    );
    eight_rounds!(
        56,
        schedule_8,
        schedule_9,
        schedule_10,
        schedule_11,
        schedule_12,
        schedule_13,
        schedule_14,
        schedule_15,
        word_a,
        word_b,
        word_c,
        word_d,
        word_e,
        word_f,
        word_g,
        word_h
    );
    let working = [
        word_a, word_b, word_c, word_d, word_e, word_f, word_g, word_h,
    ];
    add_working(state, working);
}

/// The block's 16 big-endian words (section 3.1, item 2).
pub(crate) fn block_words(block: &[u8; SHA256_BLOCK_SIZE_BYTES]) -> [u32; BLOCK_WORDS] {
    let (word_bytes, _) = block.as_chunks::<WORD_SIZE_BYTES>();
    let mut words = [0; BLOCK_WORDS];
    for (word, bytes) in words.iter_mut().zip(word_bytes) {
        *word = u32::from_be_bytes(*bytes);
    }
    words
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
