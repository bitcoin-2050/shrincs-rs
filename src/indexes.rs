// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! From hashes to chain and leaf indexes: `base_2b`, the WOTS-TW checksum, and the
//! WOTS+C constant sum (BIP 363, "`base_2b(...)`", "WOTS-TW", "WOTS+C").

use crate::engine::HashValue;
use crate::params::{
    WOTS_C_CHAIN_BITS, WOTS_C_CHAIN_COUNT, WOTS_C_CONSTANT_SUM, WOTS_TW_CHAIN_BITS,
    WOTS_TW_CHAIN_COUNT, WOTS_TW_CHAIN_COUNT1, WOTS_TW_CHAIN_COUNT2, WOTS_TW_CHECKSUM_MAX,
};

const BITS_PER_BYTE: u32 = 8;

/// The widest value `base_2b` reads: the accumulator then holds at most 16 + 7 bits.
const MAX_BITS_PER_VALUE: u32 = 16;

/// `base_2b(x, b, out_len)`: the leading `OUT * bits_per_value` bits of `bytes`, as
/// `OUT` integers of `bits_per_value` bits, most significant first; missing trailing
/// bits count as zero. `bits_per_value` is 1 to 16, so every value and the accumulator
/// (at most `bits_per_value + 7` bits) fit their types.
///
/// Written with index loops, the same steps as the C library's: the machine-checked proof of
/// both against one specification reads this shape.
#[expect(
    clippy::indexing_slicing,
    reason = "each index is compared with its bound just before its use"
)]
pub(crate) fn base_2b<const OUT: usize>(bytes: &[u8], bits_per_value: u32) -> [u16; OUT] {
    // Two comparisons rather than `RangeInclusive::contains`, which the proof tools do not model.
    debug_assert!(bits_per_value >= 1);
    debug_assert!(bits_per_value <= MAX_BITS_PER_VALUE);
    let mut values = [0; OUT];
    let mut next_index: usize = 0;
    let mut accumulator: u32 = 0;
    let mut accumulated_bits: u32 = 0;
    let value_mask = (1_u32 << bits_per_value) - 1;
    let mut value_index: usize = 0;
    while value_index < OUT {
        while accumulated_bits < bits_per_value {
            let next_byte = if next_index < bytes.len() {
                bytes[next_index]
            } else {
                0
            };
            next_index += 1;
            accumulator = (accumulator << BITS_PER_BYTE) | u32::from(next_byte);
            accumulated_bits += BITS_PER_BYTE;
        }
        accumulated_bits -= bits_per_value;
        let value = (accumulator >> accumulated_bits) & value_mask;
        accumulator &= (1_u32 << accumulated_bits) - 1;
        values[value_index] = low_16_bits(value);
        value_index += 1;
    }
    values
}

/// The low 16 bits: a `base_2b` value has at most 16.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the value is masked to at most 16 bits before"
)]
fn low_16_bits(value: u32) -> u16 {
    value as u16
}

/// `wots_tw_message_to_indexes`: the 32 message indexes of a 16-byte message, then
/// the three checksum indexes, most significant first (FIPS 205, Algorithm 7, lines 1-9).
#[expect(
    clippy::indexing_slicing,
    reason = "each index is compared with its bound just before its use"
)]
pub(crate) fn wots_tw_message_to_indexes(message: &HashValue) -> [u8; WOTS_TW_CHAIN_COUNT] {
    let message_indexes = base_2b::<WOTS_TW_CHAIN_COUNT1>(message, WOTS_TW_CHAIN_BITS);
    let mut chain_indexes = [0; WOTS_TW_CHAIN_COUNT];
    let mut index_sum: u32 = 0;
    let mut position: usize = 0;
    while position < WOTS_TW_CHAIN_COUNT1 {
        let index = u32::from(message_indexes[position]);
        index_sum += index;
        chain_indexes[position] = low_byte(index);
        position += 1;
    }
    // At most 32 * 15 = 480: never above `WOTS_TW_CHECKSUM_MAX`.
    let checksum = WOTS_TW_CHECKSUM_MAX - index_sum;
    let checksum_mask = (1_u32 << WOTS_TW_CHAIN_BITS) - 1;
    let mut position_from_end: u32 = 0;
    while position_from_end < CHECKSUM_INDEX_COUNT {
        let shift = WOTS_TW_CHAIN_BITS * position_from_end;
        let slot = WOTS_TW_CHAIN_COUNT - 1 - usize::from(low_byte(position_from_end));
        chain_indexes[slot] = low_byte((checksum >> shift) & checksum_mask);
        position_from_end += 1;
    }
    chain_indexes
}

/// `WOTS_TW_CHAIN_COUNT2` as the type of the shifts: three checksum indexes.
const CHECKSUM_INDEX_COUNT: u32 = 3;
const _: () = assert!(CHECKSUM_INDEX_COUNT as usize == WOTS_TW_CHAIN_COUNT2);

/// The WOTS+C index set of a grinding hash, if its sum is the constant sum
/// (`wots_c_map_digest`, after `H_grind`).
#[expect(
    clippy::indexing_slicing,
    reason = "each index is compared with its bound just before its use"
)]
pub(crate) fn wots_c_constant_sum_indexes(
    grind_hash: &HashValue,
) -> Option<[u8; WOTS_C_CHAIN_COUNT]> {
    let values = base_2b::<WOTS_C_CHAIN_COUNT>(grind_hash, WOTS_C_CHAIN_BITS);
    let mut chain_indexes = [0; WOTS_C_CHAIN_COUNT];
    let mut index_sum: u32 = 0;
    let mut position: usize = 0;
    while position < WOTS_C_CHAIN_COUNT {
        let value = u32::from(values[position]);
        index_sum += value;
        chain_indexes[position] = low_byte(value);
        position += 1;
    }
    if index_sum == WOTS_C_CONSTANT_SUM {
        return Some(chain_indexes);
    }
    None
}

/// The low byte of a chain index: chain indexes are below `2**4`.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a chain index has at most 4 bits"
)]
fn low_byte(value: u32) -> u8 {
    value as u8
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{ProptestConfig, any, proptest};

    use super::{base_2b, wots_c_constant_sum_indexes, wots_tw_message_to_indexes};

    /// The worked example of BIP 363 ("WOTS-TW", "Example"): checksum 260, appended as
    /// `0001 0000 0100`.
    #[test]
    fn passing_bip_checksum_example() {
        let message_indexes: [u8; 32] = [
            10, 11, 2, 2, 3, 12, 15, 8, 1, 2, 8, 2, 2, 10, 9, 13, 10, 11, 2, 2, 3, 12, 15, 8, 1, 2,
            8, 2, 2, 10, 9, 13,
        ];
        let mut message = [0; 16];
        for (byte, pair) in message.iter_mut().zip(message_indexes.chunks(2)) {
            *byte = (pair[0] << 4) | pair[1];
        }
        let indexes = wots_tw_message_to_indexes(&message);
        assert_eq!(indexes[..32], message_indexes);
        assert_eq!(indexes[32..], [1, 0, 4]);
    }

    /// Missing trailing bits count as zero: 17 bytes (136 bits) fill ten 13-bit values;
    /// an eleventh has 6 bits of input and 7 zero bits.
    #[test]
    fn neutral_missing_trailing_bits_count_as_zero() {
        let all_ones = [0xff; 17];
        let values = base_2b::<10>(&all_ones, 13);
        assert_eq!(values[..9], [0x1fff; 9]);
        let with_seven_missing_bits = base_2b::<11>(&all_ones, 13);
        assert_eq!(with_seven_missing_bits[10], 0x1fff & !0x7f);
    }

    /// FIPS 205, Algorithm 7, lines 3-7, the shifted checksum read with `base_2b`: the
    /// BIP's `wots_tw_message_to_indexes_alt`, written again from FIPS 205.
    fn fips_message_to_indexes(message: &[u8; 16]) -> Vec<u16> {
        let message_indexes = base_2b::<32>(message, 4);
        let index_sum: u32 = message_indexes.iter().map(|index| u32::from(*index)).sum();
        // FIPS 205, Algorithm 7, line 6: `(8 - ((len2 * lg_w) % 8)) % 8 = (8 - 12 % 8) % 8`.
        let checksum_shift = 4;
        let checksum = (480 - index_sum) << checksum_shift;
        let checksum_bytes = checksum.to_be_bytes();
        let checksum_indexes = base_2b::<3>(&checksum_bytes[2..], 4);
        [message_indexes.as_slice(), &checksum_indexes].concat()
    }

    /// `base_2b` by single bits, the slowest correct way.
    fn bit_by_bit<const OUT: usize>(bytes: &[u8], bits_per_value: usize) -> [u16; OUT] {
        let bit = |position: usize| -> u16 {
            let byte = bytes.get(position / 8).copied().unwrap_or(0);
            u16::from((byte >> (7 - position % 8)) & 1)
        };
        std::array::from_fn(|value_index| {
            let first_bit = value_index * bits_per_value;
            (0..bits_per_value).fold(0, |value, offset| (value << 1) | bit(first_bit + offset))
        })
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(1024))]

        #[test]
        fn derived_checksum_matches_the_fips_205_algorithm(message in any::<[u8; 16]>()) {
            let ours: Vec<u16> = wots_tw_message_to_indexes(&message).iter().map(|index| u16::from(*index)).collect();
            assert_eq!(ours, fips_message_to_indexes(&message));
        }

        #[test]
        fn derived_base_2b_matches_bit_by_bit_reading(bytes in any::<[u8; 17]>()) {
            assert_eq!(base_2b::<10>(&bytes, 13), bit_by_bit::<10>(&bytes, 13));
            assert_eq!(base_2b::<32>(&bytes, 4), bit_by_bit::<32>(&bytes, 4));
            assert_eq!(base_2b::<11>(&bytes, 13), bit_by_bit::<11>(&bytes, 13));
        }

        /// A WOTS+C index set exists exactly when the nibbles sum to 240.
        #[test]
        fn breaking_index_sets_off_the_constant_sum_are_refused(hash in any::<[u8; 16]>()) {
            let nibble_sum: u32 = hash.iter().map(|byte| u32::from(byte >> 4) + u32::from(byte & 15)).sum();
            assert_eq!(wots_c_constant_sum_indexes(&hash).is_some(), nibble_sum == 240);
        }
    }

    /// The nibbles of a hash whose sum is exactly 240 come back in order.
    #[test]
    fn inverse_constant_sum_indexes_are_the_hash_nibbles() {
        let hash = [0xF0; 16];
        let indexes = wots_c_constant_sum_indexes(&hash).unwrap();
        let expected: Vec<u8> = (0..32)
            .map(|position| if position % 2 == 0 { 15 } else { 0 })
            .collect();
        assert_eq!(indexes.to_vec(), expected);
    }
}
