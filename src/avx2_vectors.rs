// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Vectors of eight 32-bit words on x86-64 processors that have AVX2: what goes in and out of them, and the functions
//! of FIPS 180-4 on them. A vector holds one word of eight hashes, the first hash in its lowest place.
//!
//! No `unsafe` here: nothing takes a pointer, and the functions are marked `#[target_feature]` as their callers are.
//!
//! The loops go by index: the tools of the machine-checked proofs do not read iterators.

#![expect(
    clippy::indexing_slicing,
    reason = "every index is one of the 64 rounds, or a word of a value"
)]

use std::arch::x86_64::{
    __m256i, _mm256_add_epi32, _mm256_and_si256, _mm256_andnot_si256, _mm256_blendv_epi8,
    _mm256_cmpeq_epi32, _mm256_cmpgt_epi32, _mm256_extract_epi64, _mm256_madd_epi16,
    _mm256_maddubs_epi16, _mm256_movemask_epi8, _mm256_or_si256, _mm256_set_epi64x,
    _mm256_set1_epi8, _mm256_set1_epi16, _mm256_set1_epi32, _mm256_setr_epi32,
    _mm256_setzero_si256, _mm256_shuffle_epi8, _mm256_slli_epi32, _mm256_srai_epi32,
    _mm256_srli_epi32, _mm256_unpackhi_epi32, _mm256_unpackhi_epi64, _mm256_unpacklo_epi32,
    _mm256_unpacklo_epi64, _mm256_xor_si256, _mm256_zeroall,
};

use crate::engine::HashValue;
use crate::sha256_portable::ROUND_CONSTANTS;

/// One word of eight hashes.
pub(crate) type Words = __m256i;
/// A 16-byte value of each of eight hashes: its first words, its second ones, and so on.
pub(crate) type Values = [Words; WORDS_PER_VALUE];

/// Hashes side by side: one for each word of a vector.
pub(crate) const LANES: usize = 8;
pub(crate) const WORDS_PER_VALUE: usize = 4;
/// The two halves of a vector, which most instructions keep apart.
const HALVES: usize = 2;
const BYTES_PER_WORD: u32 = 4;

/// The chunks of `items`, without the items left over when its length is no multiple of `SIZE`.
#[inline]
pub(crate) fn whole_chunks<Item, const SIZE: usize>(items: &[Item]) -> &[[Item; SIZE]] {
    let (chunks, _) = items.as_chunks::<SIZE>();
    chunks
}

#[target_feature(enable = "avx2")]
#[inline]
pub(crate) fn zero() -> Words {
    _mm256_setzero_si256()
}

/// `word` for the eight hashes.
#[target_feature(enable = "avx2")]
#[inline]
pub(crate) fn repeated(word: u32) -> Words {
    _mm256_set1_epi32(word.cast_signed())
}

#[target_feature(enable = "avx2")]
#[inline]
pub(crate) fn load_words(words: [u32; LANES]) -> Words {
    let [first, second, third, fourth, fifth, sixth, seventh, eighth] = words;
    _mm256_setr_epi32(
        first.cast_signed(),
        second.cast_signed(),
        third.cast_signed(),
        fourth.cast_signed(),
        fifth.cast_signed(),
        sixth.cast_signed(),
        seventh.cast_signed(),
        eighth.cast_signed(),
    )
}

/// The constant of one round.
#[target_feature(enable = "avx2")]
#[inline]
pub(crate) fn round_constant(round: usize) -> Words {
    repeated(ROUND_CONSTANTS[round])
}

/// Zeroes the sixteen registers whole. Secrets went through them, and the cleaning that ends a signature
/// (`registers.rs`) is not written for their high halves.
#[target_feature(enable = "avx2")]
#[inline]
pub(crate) fn clear_registers() {
    _mm256_zeroall();
}

// ---- Values, in and out.

/// Swaps the bytes of each word: the words of SHA-256 are big-endian (section 3.1).
#[target_feature(enable = "avx2")]
#[inline]
fn with_bytes_swapped(words: Words) -> Words {
    let order = _mm256_set_epi64x(
        0x0c0d_0e0f_0809_0a0b,
        0x0405_0607_0001_0203,
        0x0c0d_0e0f_0809_0a0b,
        0x0405_0607_0001_0203,
    );
    _mm256_shuffle_epi8(words, order)
}

/// Exchanges rows and columns in each half: four words of a value in each vector on one side, one word of eight values
/// on the other. Its own inverse.
#[target_feature(enable = "avx2")]
#[inline]
fn transposed([first, second, third, fourth]: Values) -> Values {
    let low_of_the_first_two = _mm256_unpacklo_epi32(first, second);
    let high_of_the_first_two = _mm256_unpackhi_epi32(first, second);
    let low_of_the_last_two = _mm256_unpacklo_epi32(third, fourth);
    let high_of_the_last_two = _mm256_unpackhi_epi32(third, fourth);
    [
        _mm256_unpacklo_epi64(low_of_the_first_two, low_of_the_last_two),
        _mm256_unpackhi_epi64(low_of_the_first_two, low_of_the_last_two),
        _mm256_unpacklo_epi64(high_of_the_first_two, high_of_the_last_two),
        _mm256_unpackhi_epi64(high_of_the_first_two, high_of_the_last_two),
    ]
}

/// Two values in one vector, the first in its low half.
#[target_feature(enable = "avx2")]
#[inline]
fn load_two(first: &HashValue, second: &HashValue) -> Words {
    let [first_low, first_high] = eight_byte_halves(first);
    let [second_low, second_high] = eight_byte_halves(second);
    _mm256_set_epi64x(second_high, second_low, first_high, first_low)
}

#[inline]
fn eight_byte_halves(value: &HashValue) -> [i64; HALVES] {
    let bytes = u128::from_le_bytes(*value);
    #[expect(clippy::cast_possible_truncation, reason = "the low half, on purpose")]
    let low = bytes as u64;
    let high = (bytes >> u64::BITS) as u64;
    [low.cast_signed(), high.cast_signed()]
}

/// Eight values, one for each hash.
#[target_feature(enable = "avx2")]
#[inline]
pub(crate) fn load_values(values: [&HashValue; LANES]) -> Values {
    let [first, second, third, fourth, fifth, sixth, seventh, eighth] = values;
    transposed([
        with_bytes_swapped(load_two(first, fifth)),
        with_bytes_swapped(load_two(second, sixth)),
        with_bytes_swapped(load_two(third, seventh)),
        with_bytes_swapped(load_two(fourth, eighth)),
    ])
}

/// The same value for the eight hashes.
#[target_feature(enable = "avx2")]
#[inline]
pub(crate) fn repeated_value(value: &HashValue) -> Values {
    load_values([value; LANES])
}

/// The value of each hash.
#[target_feature(enable = "avx2")]
#[inline]
pub(crate) fn store_values(values: Values) -> [HashValue; LANES] {
    let [
        first_and_fifth,
        second_and_sixth,
        third_and_seventh,
        fourth_and_eighth,
    ] = transposed(values);
    let [first, fifth] = store_two(with_bytes_swapped(first_and_fifth));
    let [second, sixth] = store_two(with_bytes_swapped(second_and_sixth));
    let [third, seventh] = store_two(with_bytes_swapped(third_and_seventh));
    let [fourth, eighth] = store_two(with_bytes_swapped(fourth_and_eighth));
    [first, second, third, fourth, fifth, sixth, seventh, eighth]
}

#[target_feature(enable = "avx2")]
#[inline]
fn store_two(values: Words) -> [HashValue; HALVES] {
    [
        value_of_halves(
            _mm256_extract_epi64::<0>(values),
            _mm256_extract_epi64::<1>(values),
        ),
        value_of_halves(
            _mm256_extract_epi64::<2>(values),
            _mm256_extract_epi64::<3>(values),
        ),
    ]
}

#[inline]
fn value_of_halves(low: i64, high: i64) -> HashValue {
    let bytes = u128::from(low.cast_unsigned()) | (u128::from(high.cast_unsigned()) << u64::BITS);
    bytes.to_le_bytes()
}

// ---- Choices without a branch.

/// All the bits of each word where `first` is greater than `second`, as signed numbers.
#[target_feature(enable = "avx2")]
#[inline]
pub(crate) fn is_greater(first: Words, second: Words) -> Words {
    _mm256_cmpgt_epi32(first, second)
}

/// All the bits of each word that is odd.
#[target_feature(enable = "avx2")]
#[inline]
pub(crate) fn is_odd(words: Words) -> Words {
    _mm256_srai_epi32::<31>(_mm256_slli_epi32::<31>(words))
}

/// Each word divided by two.
#[target_feature(enable = "avx2")]
#[inline]
pub(crate) fn halved(words: Words) -> Words {
    _mm256_srli_epi32::<1>(words)
}

/// For each hash, the value of `if_all` where the bits of `selector` are all set, that of `if_none` where none is.
#[target_feature(enable = "avx2")]
#[inline]
pub(crate) fn selected(selector: Words, if_all: Values, if_none: Values) -> Values {
    let mut chosen = if_none;
    let mut place = 0;
    while place < WORDS_PER_VALUE {
        chosen[place] = _mm256_blendv_epi8(chosen[place], if_all[place], selector);
        place += 1;
    }
    chosen
}

/// The first hash whose 32 digits in base 16 add up to `wanted_sum`.
#[target_feature(enable = "avx2")]
#[inline]
pub(crate) fn first_with_digit_sum(values: Values, wanted_sum: u32) -> Option<usize> {
    let low_digits = _mm256_set1_epi8(0x0f);
    // At most 30 in each byte of a word, so 120 for the four words.
    let mut byte_sums = zero();
    let mut place = 0;
    while place < WORDS_PER_VALUE {
        let low = _mm256_and_si256(values[place], low_digits);
        let high = _mm256_and_si256(_mm256_srli_epi32::<4>(values[place]), low_digits);
        byte_sums = sum(byte_sums, sum(low, high));
        place += 1;
    }
    let pair_sums = _mm256_maddubs_epi16(byte_sums, _mm256_set1_epi8(1));
    let digit_sums = _mm256_madd_epi16(pair_sums, _mm256_set1_epi16(1));
    let is_wanted = _mm256_cmpeq_epi32(digit_sums, repeated(wanted_sum));
    let first_byte = _mm256_movemask_epi8(is_wanted).trailing_zeros();
    let lane = (first_byte / BYTES_PER_WORD) as usize;
    (lane < LANES).then_some(lane)
}

// ---- Values that begin in the middle of a word.

/// In each word, the low half of that of `high`, then the high half of that of `low`.
#[target_feature(enable = "avx2")]
#[inline]
pub(crate) fn straddling(high: Words, low: Words) -> Words {
    _mm256_or_si256(low_halves_raised(high), high_halves(low))
}

/// The high half of each word, as a number.
#[target_feature(enable = "avx2")]
#[inline]
pub(crate) fn high_halves(words: Words) -> Words {
    _mm256_srli_epi32::<16>(words)
}

/// The low half of each word, in the place of its high half.
#[target_feature(enable = "avx2")]
#[inline]
pub(crate) fn low_halves_raised(words: Words) -> Words {
    _mm256_slli_epi32::<16>(words)
}

// ---- Section 4.1.2.

#[target_feature(enable = "avx2")]
#[inline]
pub(crate) fn sum(first: Words, second: Words) -> Words {
    _mm256_add_epi32(first, second)
}

#[target_feature(enable = "avx2")]
#[inline]
fn different_bits(first: Words, second: Words) -> Words {
    _mm256_xor_si256(first, second)
}

/// `Ch(e, f, g)`.
#[target_feature(enable = "avx2")]
#[inline]
pub(crate) fn choose(selector: Words, if_one: Words, if_zero: Words) -> Words {
    _mm256_or_si256(
        _mm256_and_si256(selector, if_one),
        _mm256_andnot_si256(selector, if_zero),
    )
}

/// `Maj(a, b, c)`: `b`, but for the bits where it differs from both others. What one round makes of `a` and `b` is
/// what the next one needs of `b` and `c`: the compiler computes it once.
#[target_feature(enable = "avx2")]
#[inline]
pub(crate) fn majority(first: Words, second: Words, third: Words) -> Words {
    let differs_from_both =
        _mm256_and_si256(different_bits(first, second), different_bits(second, third));
    different_bits(second, differs_from_both)
}

/// `ROTR`, given as its two shifts: `RIGHT + LEFT` is 32.
#[target_feature(enable = "avx2")]
#[inline]
fn rotated<const RIGHT: i32, const LEFT: i32>(words: Words) -> Words {
    const { assert!(RIGHT + LEFT == u32::BITS.cast_signed()) };
    different_bits(
        _mm256_srli_epi32::<RIGHT>(words),
        _mm256_slli_epi32::<LEFT>(words),
    )
}

/// `Σ0`.
#[target_feature(enable = "avx2")]
#[inline]
pub(crate) fn big_sigma_0(words: Words) -> Words {
    let by_2_and_13 = different_bits(rotated::<2, 30>(words), rotated::<13, 19>(words));
    different_bits(by_2_and_13, rotated::<22, 10>(words))
}

/// `Σ1`.
#[target_feature(enable = "avx2")]
#[inline]
pub(crate) fn big_sigma_1(words: Words) -> Words {
    let by_6_and_11 = different_bits(rotated::<6, 26>(words), rotated::<11, 21>(words));
    different_bits(by_6_and_11, rotated::<25, 7>(words))
}

/// `σ0`.
#[target_feature(enable = "avx2")]
#[inline]
pub(crate) fn small_sigma_0(words: Words) -> Words {
    let rotations = different_bits(rotated::<7, 25>(words), rotated::<18, 14>(words));
    different_bits(rotations, _mm256_srli_epi32::<3>(words))
}

/// `σ1`.
#[target_feature(enable = "avx2")]
#[inline]
pub(crate) fn small_sigma_1(words: Words) -> Words {
    let rotations = different_bits(rotated::<17, 15>(words), rotated::<19, 13>(words));
    different_bits(rotations, _mm256_srli_epi32::<10>(words))
}
