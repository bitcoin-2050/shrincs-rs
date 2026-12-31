// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Hash values read from the bytes of a signature or of a key, and the bytes of hash values.

use crate::engine::HashValue;
use crate::params::HASH_SIZE_BYTES;

/// The hash value that starts at `first_byte`.
#[expect(
    clippy::indexing_slicing,
    reason = "the callers have checked the length of `bytes`"
)]
pub(crate) fn hash_value_at(bytes: &[u8], first_byte: usize) -> HashValue {
    let mut value = [0; HASH_SIZE_BYTES];
    value.copy_from_slice(&bytes[first_byte..first_byte + HASH_SIZE_BYTES]);
    value
}

/// The first `COUNT` hash values of `bytes`.
#[expect(clippy::indexing_slicing, reason = "`index` stays below `COUNT`")]
pub(crate) fn hash_values<const COUNT: usize>(bytes: &[u8]) -> [HashValue; COUNT] {
    let mut values = [[0; HASH_SIZE_BYTES]; COUNT];
    let mut index = 0;
    while index < COUNT {
        values[index] = hash_value_at(bytes, HASH_SIZE_BYTES * index);
        index += 1;
    }
    values
}

/// The bytes of `COUNT` hash values, one after the other: `SIZE_BYTES` is `HASH_SIZE_BYTES * COUNT`.
#[expect(
    clippy::indexing_slicing,
    reason = "each value has its place in the array"
)]
pub(crate) fn joined_values<const COUNT: usize, const SIZE_BYTES: usize>(
    values: &[HashValue; COUNT],
) -> [u8; SIZE_BYTES] {
    debug_assert_eq!(SIZE_BYTES, HASH_SIZE_BYTES * COUNT);
    let mut joined = [0; SIZE_BYTES];
    let mut index = 0;
    while index < COUNT {
        let first_byte = HASH_SIZE_BYTES * index;
        joined[first_byte..first_byte + HASH_SIZE_BYTES].copy_from_slice(&values[index]);
        index += 1;
    }
    joined
}
