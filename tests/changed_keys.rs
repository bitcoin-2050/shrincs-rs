// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! A key that has changed must not get a new state record, which would sign again with the leaves of the
//! true key, nor give a signature that nobody can verify, with a state or without.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

use bitcoin2050_shrincs::{
    FxmssStructure, KeyError, STATE_RECORD_SIZE_BYTES, SecretKey, Sha256Engine, SignError,
    Signature, StateError, StateRecord, TreeShape, generate_keys, sign_stateful, sign_stateless,
    sign_stateless_with_engine, verify,
};
use sha2::{Digest as _, Sha256};

const MESSAGE_SEED_OFFSET: usize = 16;
const PUBLIC_SEED_OFFSET: usize = 32;
const STATELESS_ROOT_OFFSET: usize = 48;
const STRUCTURE_OFFSET: usize = 64;
const DEPTH_OFFSET: usize = 65;
const STATEFUL_ROOT_OFFSET: usize = 66;
/// The bytes of a key that decide its roots, and the first and last byte of each root: `sk_seed`,
/// `pk_seed`, `sl_root`, the depth, `sf_root`.
const CHANGED_OFFSETS: [usize; 7] = [
    0,
    32,
    STATELESS_ROOT_OFFSET,
    63,
    65,
    STATEFUL_ROOT_OFFSET,
    81,
];

fn true_key(shape: TreeShape) -> SecretKey {
    generate_keys(&[0x2a; 48], FxmssStructure::new(shape, 2).unwrap())
}

fn with_changed_byte(secret_key: &SecretKey, offset: usize) -> SecretKey {
    let mut bytes = secret_key.to_bytes();
    bytes[offset] ^= 1;
    SecretKey::from_bytes(&bytes).unwrap()
}

fn with_a_zero_stateful_root(secret_key: &SecretKey) -> SecretKey {
    let mut bytes = secret_key.to_bytes();
    bytes[STATEFUL_ROOT_OFFSET..].fill(0);
    SecretKey::from_bytes(&bytes).unwrap()
}

fn with_a_zero_stateless_root(secret_key: &SecretKey) -> SecretKey {
    let mut bytes = secret_key.to_bytes();
    bytes[STATELESS_ROOT_OFFSET..STRUCTURE_OFFSET].fill(0);
    SecretKey::from_bytes(&bytes).unwrap()
}

/// A changed key gets no record: a new one would start at counter 0, on leaves already used.
#[test]
fn breaking_record_for_an_inconsistent_key_is_refused() {
    let secret_key = true_key(TreeShape::Unbalanced);
    for offset in CHANGED_OFFSETS {
        let changed_key = with_changed_byte(&secret_key, offset);
        for engine in [Sha256Engine::portable(), Sha256Engine::fastest()] {
            assert_eq!(
                StateRecord::new_with_engine(engine, &changed_key).unwrap_err(),
                KeyError::Inconsistent,
                "byte {offset}"
            );
        }
    }
}

/// A record written by hand, with a right checksum, for a key that `StateRecord::new` would refuse.
fn forged_record(secret_key: &SecretKey, next_counter: u64) -> StateRecord {
    let mut bytes = [0; STATE_RECORD_SIZE_BYTES];
    bytes[..8].copy_from_slice(b"SHRSTAT1");
    bytes[8..56].copy_from_slice(&secret_key.public_key().to_bytes());
    bytes[56..64].copy_from_slice(&next_counter.to_be_bytes());
    let checksum = Sha256::digest(&bytes[..64]);
    bytes[64..].copy_from_slice(&checksum);
    StateRecord::from_bytes(bytes)
}

fn sign_first_leaf(secret_key: &SecretKey) -> Result<Signature, SignError> {
    let reservation = forged_record(secret_key, 0).reserve(secret_key).unwrap();
    sign_stateful(b"", b"", secret_key, reservation)
}

/// Every change that moves the root of the tree away from the root the key holds, on both shapes. The
/// stateless root is not on this path: the record and the reservation bind it.
#[test]
fn breaking_stateful_signing_refuses_a_key_whose_stateful_root_is_not_its_own() {
    for shape in [TreeShape::Unbalanced, TreeShape::Balanced] {
        let secret_key = true_key(shape);
        for offset in CHANGED_OFFSETS {
            if (STATELESS_ROOT_OFFSET..STATELESS_ROOT_OFFSET + 16).contains(&offset) {
                continue;
            }
            let changed_key = with_changed_byte(&secret_key, offset);
            assert_eq!(
                sign_first_leaf(&changed_key).unwrap_err(),
                SignError::InconsistentSecretKey,
                "byte {offset}"
            );
        }
    }
}

/// A key whose depth has changed keeps its public key: it takes the reservation of the true key, for a leaf that its own
/// tree does not have.
#[test]
fn breaking_a_reservation_past_the_tree_of_a_changed_key_is_refused() {
    let secret_key = true_key(TreeShape::Unbalanced);
    let mut record = StateRecord::new(&secret_key).unwrap();
    record.reserve(&secret_key).unwrap();
    record.reserve(&secret_key).unwrap();
    let last_leaf = record.reserve(&secret_key).unwrap();
    let mut bytes = secret_key.to_bytes();
    bytes[DEPTH_OFFSET] = 1;
    let changed_key = SecretKey::from_bytes(&bytes).unwrap();
    assert_eq!(
        sign_stateful(b"m", b"", &changed_key, last_leaf),
        Err(SignError::StatefulBudgetSpent { counter: 2 })
    );
}

/// Each bit of the structure, for each shape at depth 3. No root of the signatures without a state depends on it: they
/// are good, or there is no such tree and the key is not read. That is 7 bits of the shape, and at depth 3 the bits that
/// give more than 32 levels to a balanced tree.
#[test]
fn neutral_a_bit_changed_in_the_structure_gives_a_good_signature_or_no_key() {
    for (shape, keys_not_read) in [(TreeShape::Unbalanced, 7), (TreeShape::Balanced, 7 + 3)] {
        let secret_key = generate_keys(&[0x2a; 48], FxmssStructure::new(shape, 3).unwrap());
        let public_key = secret_key.public_key().to_bytes();
        let mut refusals = 0;
        for bit in 0..16 {
            let mut bytes = secret_key.to_bytes();
            bytes[STRUCTURE_OFFSET + bit / 8] ^= 1 << (bit % 8);
            let changed_key = match SecretKey::from_bytes(&bytes) {
                Ok(changed_key) => changed_key,
                Err(refusal) => {
                    assert!(matches!(refusal, KeyError::InvalidFxmssStructure { .. }));
                    refusals += 1;
                    continue;
                }
            };
            let signature = sign_stateless(b"m", b"", &changed_key, None).unwrap();
            let verdict = verify(b"m", signature.as_bytes(), b"", &public_key);
            assert!(verdict.is_ok(), "bit {bit}");
        }
        assert_eq!(refusals, keys_not_read, "{shape:?}");
    }
}

/// A root of zeros says that the key does not sign with a state (BIP 363, "Disabling a Signing
/// Component").
#[test]
fn breaking_stateful_signing_with_a_zero_stateful_root_is_refused() {
    let secret_key = with_a_zero_stateful_root(&true_key(TreeShape::Unbalanced));
    assert_eq!(
        sign_first_leaf(&secret_key).unwrap_err(),
        SignError::InconsistentSecretKey
    );
}

/// Both computations of a signature without a state start from the same changed key, and agree: only the
/// root of the key says that nobody can verify what comes out. The first and last byte of the two seeds that
/// this root depends on, and of the root; `tests/one_wrong_bit.py` tries each byte of the key.
#[test]
fn breaking_stateless_signing_refuses_a_key_whose_stateless_root_is_not_its_own() {
    let secret_key = true_key(TreeShape::Unbalanced);
    let ends_of_each_field = [
        0,
        MESSAGE_SEED_OFFSET - 1,
        PUBLIC_SEED_OFFSET,
        STATELESS_ROOT_OFFSET - 1,
        STATELESS_ROOT_OFFSET,
        STRUCTURE_OFFSET - 1,
    ];
    for offset in ends_of_each_field {
        let changed_key = with_changed_byte(&secret_key, offset);
        assert_eq!(
            sign_stateless(b"m", b"", &changed_key, None),
            Err(SignError::InconsistentSecretKey),
            "byte {offset}"
        );
    }
}

/// The same refusal from every engine, on the other shape, and with bytes drawn for the signature.
#[test]
fn breaking_every_engine_refuses_a_changed_key_without_a_state() {
    let changed_key = with_changed_byte(&true_key(TreeShape::Balanced), 0);
    for engine in [Sha256Engine::portable(), Sha256Engine::fastest()] {
        assert_eq!(
            sign_stateless_with_engine(engine, b"m", b"ctx", &changed_key, Some(&[7; 16])),
            Err(SignError::InconsistentSecretKey)
        );
    }
}

/// A root that was replaced says that the key does not sign without a state, and its signer must not
/// (BIP 363, "Disabling a Signing Component").
#[test]
fn breaking_stateless_signing_with_a_zero_stateless_root_is_refused() {
    let secret_key = with_a_zero_stateless_root(&true_key(TreeShape::Unbalanced));
    assert_eq!(
        sign_stateless(b"m", b"", &secret_key, None),
        Err(SignError::InconsistentSecretKey)
    );
}

/// `sk_prf` chooses the randomness of a signature, and the structure is that of the other tree: with
/// either one changed, a signature without a state is still good for the true public key.
#[test]
fn neutral_a_change_that_leaves_the_stateless_root_alone_still_signs_without_a_state() {
    let secret_key = true_key(TreeShape::Unbalanced);
    let public_key = secret_key.public_key().to_bytes();
    for offset in [MESSAGE_SEED_OFFSET, STRUCTURE_OFFSET] {
        let changed_key = with_changed_byte(&secret_key, offset);
        let signature = sign_stateless(b"m", b"", &changed_key, None).unwrap();
        assert!(
            verify(b"m", signature.as_bytes(), b"", &public_key).is_ok(),
            "byte {offset}"
        );
    }
}

/// The key put back as it was signs again, with the same bytes.
#[test]
fn inverse_a_key_put_back_signs_the_same_bytes_without_a_state() {
    let secret_key = true_key(TreeShape::Unbalanced);
    let before = sign_stateless(b"m", b"", &secret_key, None).unwrap();
    let changed_key = with_changed_byte(&secret_key, 0);
    assert_eq!(
        sign_stateless(b"m", b"", &changed_key, None),
        Err(SignError::InconsistentSecretKey)
    );
    let put_back = with_changed_byte(&changed_key, 0);
    assert_eq!(sign_stateless(b"m", b"", &put_back, None), Ok(before));
}

/// A changed stateful root is another public key, and a signature without a state is good for that one
/// alone. A key may have such a root on purpose, to sign without a state only, so the signer gives the
/// signature: the check of the key, before it is used, is what sees the change.
#[test]
fn derived_a_changed_stateful_root_is_seen_by_the_check_of_the_key() {
    let secret_key = true_key(TreeShape::Unbalanced);
    let changed_key = with_changed_byte(&secret_key, STATEFUL_ROOT_OFFSET);
    let signature = sign_stateless(b"m", b"", &changed_key, None).unwrap();
    let verdict_with = |key: &SecretKey| {
        let public_key = key.public_key().to_bytes();
        verify(b"m", signature.as_bytes(), b"", &public_key).is_ok()
    };
    assert!(verdict_with(&changed_key));
    assert!(!verdict_with(&secret_key));
    let structure = secret_key.structure();
    assert!(!changed_key.is_consistent_with(structure, Sha256Engine::fastest()));
}

/// The limit of the record: its checksum shows damage, not forgery. Whoever can write the file can take
/// the counter back, and the record says nothing.
#[test]
fn derived_a_record_with_an_older_counter_and_a_right_checksum_is_accepted() {
    let secret_key = true_key(TreeShape::Unbalanced);
    let mut record = StateRecord::new(&secret_key).unwrap();
    record.reserve(&secret_key).unwrap();
    record.reserve(&secret_key).unwrap();
    let mut forged = forged_record(&secret_key, 1);
    assert_eq!(forged.reserve(&secret_key).unwrap().counter(), 1);
}

/// The limit of the check: no root depends on `sk_prf`, so a change there is not seen. The public key does
/// not move, so the record is that of the true key, and its leaves are taken in the same order.
#[test]
fn derived_a_changed_message_seed_is_not_seen_and_keeps_the_record() {
    let secret_key = true_key(TreeShape::Unbalanced);
    let record = StateRecord::new(&secret_key).unwrap().to_bytes();
    for offset in MESSAGE_SEED_OFFSET..MESSAGE_SEED_OFFSET + 16 {
        let changed_key = with_changed_byte(&secret_key, offset);
        assert!(changed_key.is_consistent(Sha256Engine::fastest()));
        let record_of_changed_key = StateRecord::new(&changed_key).unwrap();
        assert_eq!(record_of_changed_key.to_bytes(), record, "byte {offset}");
    }
}

/// The record of the true key gives nothing to the changed one, and a reservation taken before the
/// change does not sign after it.
#[test]
fn breaking_a_changed_stateless_root_uses_no_leaf_of_the_true_key() {
    let secret_key = true_key(TreeShape::Unbalanced);
    let changed_key = with_changed_byte(&secret_key, STATELESS_ROOT_OFFSET);
    let mut record = StateRecord::new(&secret_key).unwrap();
    let reservation = record.reserve(&secret_key).unwrap();
    assert_eq!(
        sign_stateful(b"", b"", &changed_key, reservation).unwrap_err(),
        SignError::ReservationForAnotherKey
    );
    assert_eq!(record.reserve(&changed_key), Err(StateError::AnotherKey));
}

/// A key without a stateful root still signs without state, and gets no record.
#[test]
fn neutral_a_zero_stateful_root_still_signs_without_state() {
    let secret_key = with_a_zero_stateful_root(&true_key(TreeShape::Unbalanced));
    let signature = sign_stateless(b"", b"", &secret_key, None).unwrap();
    let public_key = secret_key.public_key().to_bytes();
    verify(b"", signature.as_bytes(), b"", &public_key).unwrap();
    assert_eq!(
        StateRecord::new(&secret_key).unwrap_err(),
        KeyError::Inconsistent
    );
}

/// The true key, read back from its bytes, gets the record it had.
#[test]
fn inverse_a_key_read_back_gets_the_same_first_record() {
    for shape in [TreeShape::Unbalanced, TreeShape::Balanced] {
        let secret_key = true_key(shape);
        let read_back = SecretKey::from_bytes(&secret_key.to_bytes()).unwrap();
        assert_eq!(
            StateRecord::new(&read_back).unwrap().to_bytes(),
            StateRecord::new(&secret_key).unwrap().to_bytes()
        );
    }
}
