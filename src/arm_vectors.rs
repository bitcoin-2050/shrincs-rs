// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Vectors of four 32-bit words on 64-bit ARM processors: what goes in and out of them, and the functions of
//! FIPS 180-4 on them. Little-endian only: the first word of a vector is its lowest.
//!
//! The functions are marked `#[target_feature]` as their callers are, so that they become part of them.

use std::arch::aarch64::{
    uint16x8_t, uint32x4_t, vaddlvq_u8, vaddq_u8, vaddq_u32, vandq_u8, vbslq_u32, vcombine_u64,
    vcreate_u64, vdupq_laneq_u32, vdupq_n_s32, vdupq_n_u8, vdupq_n_u32, veorq_u32, vextq_u16,
    vgetq_lane_u64, vreinterpretq_u8_u32, vreinterpretq_u8_u64, vreinterpretq_u16_u32,
    vreinterpretq_u16_u64, vreinterpretq_u32_u8, vreinterpretq_u32_u16, vreinterpretq_u32_u64,
    vreinterpretq_u64_u8, vreinterpretq_u64_u32, vrev32q_u8, vrev32q_u16, vshlq_n_u32, vshlq_u32,
    vshrq_n_u8, vshrq_n_u32, vsliq_n_u32, vsriq_n_u32, vtrn1q_u32, vtrn1q_u64, vtrn2q_u32,
    vtrn2q_u64,
};

use crate::engine::HashValue;
use crate::params::HASH_SIZE_BYTES;
use crate::sha256_portable::ROUND_CONSTANTS;

/// Four words of one hash, or one word of four hashes.
pub(crate) type Words = uint32x4_t;
/// Eight 16-bit halves of words, in the order of the message.
pub(crate) type Halves = uint16x8_t;

pub(crate) const WORDS_PER_VECTOR: usize = 4;
/// An address has 22 bytes, so what follows it begins in the middle of a word. Its last three halves are kept at
/// the end of a vector, after five that are not used.
const UNUSED_HALVES: i32 = 5;
/// The byte `0x80` that ends a message (section 5.1.1), then a zero.
pub(crate) const PADDING_START: u32 = 0x8000;

/// The chunks of `items`, without the items left over when its length is no multiple of `SIZE`.
#[inline]
pub(crate) fn whole_chunks<Item, const SIZE: usize>(items: &[Item]) -> &[[Item; SIZE]] {
    let (chunks, _) = items.as_chunks::<SIZE>();
    chunks
}

#[target_feature(enable = "sha2")]
#[inline]
pub(crate) fn zero() -> Words {
    vdupq_n_u32(0)
}

/// `word` four times.
#[target_feature(enable = "sha2")]
#[inline]
pub(crate) fn repeated(word: u32) -> Words {
    vdupq_n_u32(word)
}

#[target_feature(enable = "sha2")]
#[inline]
pub(crate) fn load_words([first, second, third, fourth]: [u32; WORDS_PER_VECTOR]) -> Words {
    let low = u64::from(first) | (u64::from(second) << 32);
    let high = u64::from(third) | (u64::from(fourth) << 32);
    vreinterpretq_u32_u64(vcombine_u64(vcreate_u64(low), vcreate_u64(high)))
}

/// The four big-endian words of a hash value.
#[target_feature(enable = "sha2")]
#[inline]
pub(crate) fn load_value(value: &HashValue) -> Words {
    let bytes = u128::from_le_bytes(*value);
    #[expect(clippy::cast_possible_truncation, reason = "the low half, on purpose")]
    let low = vcreate_u64(bytes as u64);
    let high = vcreate_u64((bytes >> 64) as u64);
    vreinterpretq_u32_u8(vrev32q_u8(vreinterpretq_u8_u64(vcombine_u64(low, high))))
}

#[target_feature(enable = "sha2")]
#[inline]
pub(crate) fn store_value(words: Words) -> HashValue {
    let bytes = vreinterpretq_u64_u8(vrev32q_u8(vreinterpretq_u8_u32(words)));
    let low = u128::from(vgetq_lane_u64::<0>(bytes));
    let high = u128::from(vgetq_lane_u64::<1>(bytes));
    (low | (high << 64)).to_le_bytes()
}

/// The constants of the rounds `4 * group` to `4 * group + 3`.
#[target_feature(enable = "sha2")]
#[inline]
pub(crate) fn round_constants(group: usize) -> Words {
    let groups = whole_chunks::<u32, WORDS_PER_VECTOR>(&ROUND_CONSTANTS);
    #[expect(clippy::indexing_slicing, reason = "one of the 16 groups of rounds")]
    load_words(groups[group])
}

/// The constant of one round, for four hashes.
#[target_feature(enable = "sha2")]
#[inline]
pub(crate) fn round_constant(round: usize) -> Words {
    #[expect(clippy::indexing_slicing, reason = "one of the 64 rounds")]
    repeated(ROUND_CONSTANTS[round])
}

/// Each word of `words` four times, in a vector of its own.
#[target_feature(enable = "sha2")]
#[inline]
pub(crate) fn words_apart(words: Words) -> [Words; WORDS_PER_VECTOR] {
    [
        vdupq_laneq_u32::<0>(words),
        vdupq_laneq_u32::<1>(words),
        vdupq_laneq_u32::<2>(words),
        vdupq_laneq_u32::<3>(words),
    ]
}

/// From four words of each of four hashes, one word of the four in each vector; or the other way round.
#[target_feature(enable = "sha2")]
#[inline]
pub(crate) fn transposed(
    [first, second, third, fourth]: [Words; WORDS_PER_VECTOR],
) -> [Words; WORDS_PER_VECTOR] {
    let even_of_the_first_two = vreinterpretq_u64_u32(vtrn1q_u32(first, second));
    let odd_of_the_first_two = vreinterpretq_u64_u32(vtrn2q_u32(first, second));
    let even_of_the_last_two = vreinterpretq_u64_u32(vtrn1q_u32(third, fourth));
    let odd_of_the_last_two = vreinterpretq_u64_u32(vtrn2q_u32(third, fourth));
    [
        vreinterpretq_u32_u64(vtrn1q_u64(even_of_the_first_two, even_of_the_last_two)),
        vreinterpretq_u32_u64(vtrn1q_u64(odd_of_the_first_two, odd_of_the_last_two)),
        vreinterpretq_u32_u64(vtrn2q_u64(even_of_the_first_two, even_of_the_last_two)),
        vreinterpretq_u32_u64(vtrn2q_u64(odd_of_the_first_two, odd_of_the_last_two)),
    ]
}

/// `node` and its sibling, in the order that `H` takes them: the node is on the right when the lowest bit of its
/// index is 1. No branch, which the processor would guess wrong every other time.
#[target_feature(enable = "sha2")]
#[inline]
pub(crate) fn ordered(node: Words, sibling: Words, node_index: u32) -> [Words; 2] {
    let is_on_the_right = repeated(0_u32.wrapping_sub(node_index & 1));
    [
        vbslq_u32(is_on_the_right, sibling, node),
        vbslq_u32(is_on_the_right, node, sibling),
    ]
}

/// The sum of the 32 digits of a value in base 16.
#[target_feature(enable = "sha2")]
#[inline]
pub(crate) fn sum_of_digits(value: Words) -> u32 {
    let bytes = vreinterpretq_u8_u32(value);
    let digit_pairs = vaddq_u8(vandq_u8(bytes, vdupq_n_u8(0x0f)), vshrq_n_u8::<4>(bytes));
    u32::from(vaddlvq_u8(digit_pairs))
}

// ---- Values that begin in the middle of a word.

/// Four words as eight halves.
#[target_feature(enable = "sha2")]
#[inline]
pub(crate) fn halves_of(words: Words) -> Halves {
    vrev32q_u16(vreinterpretq_u16_u32(words))
}

/// Three halves of a message, at the end of a vector: `word`, then the high half of `next_word`.
#[target_feature(enable = "sha2")]
#[inline]
pub(crate) fn last_three_halves(word: u32, next_word: u32) -> Halves {
    let halves = (u64::from(word >> 16) << 16)
        | (u64::from(word & 0xffff) << 32)
        | (u64::from(next_word >> 16) << 48);
    vreinterpretq_u16_u64(vcombine_u64(vcreate_u64(0), vcreate_u64(halves)))
}

/// What comes after the last value of a message.
#[target_feature(enable = "sha2")]
#[inline]
pub(crate) fn padding_start() -> Halves {
    let halves = vcreate_u64(u64::from(PADDING_START));
    vreinterpretq_u16_u64(vcombine_u64(halves, vcreate_u64(0)))
}

/// Four words of a message: the last three halves of `before`, then the first five of `after`.
#[target_feature(enable = "sha2")]
#[inline]
pub(crate) fn joined(before: Halves, after: Halves) -> Words {
    vreinterpretq_u32_u16(vrev32q_u16(vextq_u16::<UNUSED_HALVES>(before, after)))
}

/// In each word, the low half of that of `high`, then the high half of that of `low`.
#[target_feature(enable = "sha2")]
#[inline]
pub(crate) fn straddling(high: Words, low: Words) -> Words {
    vsliq_n_u32::<16>(high_halves(low), high)
}

/// In each word, the high half of that of `high`, then the high half of that of `low`.
#[target_feature(enable = "sha2")]
#[inline]
pub(crate) fn with_high_halves(high: Words, low: Words) -> Words {
    vsriq_n_u32::<16>(high, low)
}

/// The high half of each word, as a number.
#[target_feature(enable = "sha2")]
#[inline]
pub(crate) fn high_halves(words: Words) -> Words {
    vshrq_n_u32::<16>(words)
}

/// The low half of each word, in the place of its high half.
#[target_feature(enable = "sha2")]
#[inline]
pub(crate) fn low_halves_raised(words: Words) -> Words {
    vshlq_n_u32::<16>(words)
}

/// `words / 2**bits`.
#[target_feature(enable = "sha2")]
#[inline]
pub(crate) fn shifted_right(words: Words, bits: u8) -> Words {
    vshlq_u32(words, vdupq_n_s32(-i32::from(bits)))
}

// ---- Section 4.1.2, on one word of four hashes.

#[target_feature(enable = "sha2")]
#[inline]
pub(crate) fn sum(first: Words, second: Words) -> Words {
    vaddq_u32(first, second)
}

/// `Ch(e, f, g)`.
#[target_feature(enable = "sha2")]
#[inline]
pub(crate) fn choose(selector: Words, if_one: Words, if_zero: Words) -> Words {
    vbslq_u32(selector, if_one, if_zero)
}

/// `Maj(a, b, c)`: where the first two differ, the third decides.
#[target_feature(enable = "sha2")]
#[inline]
pub(crate) fn majority(first: Words, second: Words, third: Words) -> Words {
    vbslq_u32(veorq_u32(first, second), third, second)
}

/// `Σ0`.
#[target_feature(enable = "sha2")]
#[inline]
pub(crate) fn big_sigma_0(words: Words) -> Words {
    let by_2 = vsriq_n_u32::<2>(vshlq_n_u32::<30>(words), words);
    let by_13 = vsriq_n_u32::<13>(vshlq_n_u32::<19>(words), words);
    let by_22 = vsriq_n_u32::<22>(vshlq_n_u32::<10>(words), words);
    veorq_u32(veorq_u32(by_2, by_13), by_22)
}

/// `Σ1`.
#[target_feature(enable = "sha2")]
#[inline]
pub(crate) fn big_sigma_1(words: Words) -> Words {
    let by_6 = vsriq_n_u32::<6>(vshlq_n_u32::<26>(words), words);
    let by_11 = vsriq_n_u32::<11>(vshlq_n_u32::<21>(words), words);
    let by_25 = vsriq_n_u32::<25>(vshlq_n_u32::<7>(words), words);
    veorq_u32(veorq_u32(by_6, by_11), by_25)
}

const _: () = assert!(HASH_SIZE_BYTES == WORDS_PER_VECTOR * 4);
