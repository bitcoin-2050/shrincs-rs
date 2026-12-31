// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The state record in memory: each reservation gives the next counter once, a damaged or foreign
//! record is refused and left as it was, and its bytes are those of the C library.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

mod support;

use std::collections::BTreeSet;

use bitcoin2050_shrincs::{
    FxmssStructure, STATE_RECORD_SIZE_BYTES, SecretKey, SignError, StateError, StateRecord,
    TreeShape, generate_keys, sign_stateful, verify,
};
use sha2::{Digest as _, Sha256};

fn key(seed_byte: u8, shape: TreeShape, depth: u8) -> SecretKey {
    generate_keys(&[seed_byte; 48], FxmssStructure::new(shape, depth).unwrap())
}

/// Every counter of the budget once, each signing with a leaf of its own, then a refusal.
#[test]
fn passing_every_counter_is_reserved_once_and_signs_with_its_own_leaf() {
    for (shape, depth, budget) in [(TreeShape::Unbalanced, 3, 4), (TreeShape::Balanced, 2, 4)] {
        let secret_key = key(1, shape, depth);
        let public_key = secret_key.public_key().to_bytes();
        let mut record = StateRecord::new(&secret_key).unwrap();
        let mut leaves = BTreeSet::new();
        for expected_counter in 0..budget {
            let reservation = record.reserve(&secret_key).unwrap();
            assert_eq!(reservation.counter(), expected_counter);
            let signature = sign_stateful(b"message", b"", &secret_key, reservation).unwrap();
            verify(b"message", signature.as_bytes(), b"", &public_key).unwrap();
            leaves.insert((signature.as_bytes()[0], signature.as_bytes()[17]));
        }
        assert_eq!(leaves.len(), usize::try_from(budget).unwrap());
        assert_eq!(
            record.reserve(&secret_key),
            Err(StateError::Exhausted { budget })
        );
    }
}

/// A changed byte anywhere is refused, and the record keeps its bytes.
#[test]
fn breaking_a_damaged_record_is_refused_and_left_as_it_was() {
    let secret_key = key(2, TreeShape::Unbalanced, 3);
    let intact = StateRecord::new(&secret_key).unwrap().to_bytes();
    for position in 0..STATE_RECORD_SIZE_BYTES {
        let mut bytes = intact;
        bytes[position] ^= 0x10;
        let mut damaged = StateRecord::from_bytes(bytes);
        assert_eq!(
            damaged.reserve(&secret_key),
            Err(StateError::Corrupt),
            "byte {position}"
        );
        assert_eq!(damaged.to_bytes(), bytes);
    }
}

/// The record and the reservation of one key do nothing for another.
#[test]
fn breaking_a_record_or_a_reservation_of_another_key_is_refused() {
    let owner = key(3, TreeShape::Unbalanced, 3);
    let stranger = key(4, TreeShape::Unbalanced, 3);
    let mut record = StateRecord::new(&owner).unwrap();
    assert_eq!(record.reserve(&stranger), Err(StateError::AnotherKey));
    let reservation = record.reserve(&owner).unwrap();
    assert_eq!(reservation.public_key(), &owner.public_key().to_bytes());
    assert_eq!(
        sign_stateful(b"message", b"", &stranger, reservation).unwrap_err(),
        SignError::ReservationForAnotherKey
    );
}

/// Reading the counter changes nothing; only a reservation moves it.
#[test]
fn neutral_reading_the_counter_does_not_move_it() {
    let secret_key = key(5, TreeShape::Unbalanced, 3);
    let mut record = StateRecord::new(&secret_key).unwrap();
    record.reserve(&secret_key).unwrap();
    let before = record.to_bytes();
    for _ in 0..3 {
        assert_eq!(record.next_counter(&secret_key), Ok(1));
    }
    assert_eq!(record.to_bytes(), before);
}

/// What a reservation wrote is what a record read back from those bytes continues from.
#[test]
fn inverse_a_record_written_then_read_back_continues_where_it_was() {
    let secret_key = key(6, TreeShape::Balanced, 3);
    let mut record = StateRecord::new(&secret_key).unwrap();
    record.reserve(&secret_key).unwrap();
    record.reserve(&secret_key).unwrap();
    let mut read_back = StateRecord::from_bytes(record.to_bytes());
    assert_eq!(read_back.reserve(&secret_key).unwrap().counter(), 2);
}

/// The layout, byte for byte, as the C library writes it: `SHRSTAT1`, the public key, the next
/// counter big-endian, and the SHA-256 of the 64 bytes before it.
#[test]
fn derived_the_record_layout_is_the_one_of_the_c_library() {
    let secret_key = key(7, TreeShape::Unbalanced, 8);
    let mut record = StateRecord::new(&secret_key).unwrap();
    for _ in 0..5 {
        record.reserve(&secret_key).unwrap();
    }
    let bytes = record.to_bytes();
    assert_eq!(&bytes[..8], b"SHRSTAT1");
    assert_eq!(bytes[8..56], secret_key.public_key().to_bytes());
    assert_eq!(bytes[56..64], 5_u64.to_be_bytes());
    let checksum: [u8; 32] = Sha256::digest(&bytes[..64]).into();
    assert_eq!(bytes[64..], checksum);
}

/// Nothing in a record is secret: a log may show it whole.
#[test]
fn derived_a_record_shows_its_bytes() {
    let record = StateRecord::new(&key(7, TreeShape::Unbalanced, 2)).unwrap();
    let expected = format!("StateRecord {{ bytes: {:?} }}", record.to_bytes());
    assert_eq!(format!("{record:?}"), expected);
}
