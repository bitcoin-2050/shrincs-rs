// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Keys and trees: what the BIP does not support is refused with its values, the extreme trees are
//! accepted, and a key read back is the same key.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::{BuildHasher, BuildHasherDefault, DefaultHasher};

use bitcoin2050_shrincs::{
    FxmssStructure, KeyError, PublicKey, SecretKey, Sha256Engine, SignError, StateRecord,
    TreeShape, generate_keys, sign_stateful, sign_stateless,
};

/// Where the two bytes of the structure are in a secret key.
const STRUCTURE_OFFSET: usize = 64;

fn small_key() -> SecretKey {
    generate_keys(
        &[0x2a; 48],
        FxmssStructure::new(TreeShape::Unbalanced, 2).unwrap(),
    )
}

/// An unknown shape, a depth of zero, and a balanced depth above 32, given as two bytes and inside a
/// secret key.
#[test]
fn breaking_invalid_structures_are_refused() {
    let key_bytes = small_key().to_bytes();
    for [shape_byte, depth] in [[2, 5], [255, 1], [0, 0], [1, 0], [1, 33], [1, 255]] {
        let expected = KeyError::InvalidFxmssStructure { shape_byte, depth };
        let structure = FxmssStructure::from_bytes([shape_byte, depth]);
        assert_eq!(structure, Err(expected));
        let mut changed_bytes = key_bytes;
        changed_bytes[STRUCTURE_OFFSET..STRUCTURE_OFFSET + 2].copy_from_slice(&[shape_byte, depth]);
        assert_eq!(SecretKey::from_bytes(&changed_bytes).unwrap_err(), expected);
    }
}

#[test]
fn breaking_secret_key_of_wrong_length_is_refused() {
    for length_bytes in [0, 81, 83] {
        assert_eq!(
            SecretKey::from_bytes(&vec![0; length_bytes]).unwrap_err(),
            KeyError::SecretKeyLength { length_bytes }
        );
    }
}

/// A context of 256 bytes is refused on both paths.
#[test]
fn breaking_signing_with_a_context_of_256_bytes_is_refused() {
    let secret_key = small_key();
    let refused = SignError::ContextTooLong { length_bytes: 256 };
    let long_context = [0; 256];
    assert_eq!(
        sign_stateless(b"", &long_context, &secret_key, None).unwrap_err(),
        refused
    );
    let mut record = StateRecord::new(&secret_key).unwrap();
    let reservation = record.reserve(&secret_key).unwrap();
    assert_eq!(
        sign_stateful(b"", &long_context, &secret_key, reservation).unwrap_err(),
        refused
    );
}

/// The smallest and the deepest trees of each shape are accepted, with the number of signatures the
/// BIP gives them.
#[test]
fn neutral_extreme_supported_structures_are_accepted() {
    for (shape, depth, budget) in [
        (TreeShape::Unbalanced, 1, 2),
        (TreeShape::Unbalanced, 255, 256),
        (TreeShape::Balanced, 1, 2),
        (TreeShape::Balanced, 32, 1 << 32),
    ] {
        let structure = FxmssStructure::new(shape, depth).unwrap();
        assert_eq!(structure.signature_budget(), budget);
        assert_eq!((structure.shape(), structure.depth()), (shape, depth));
    }
}

/// A key read then written is the same 82 bytes, and it is consistent with its own seed.
#[test]
fn inverse_secret_key_read_then_written_is_consistent() {
    let key_bytes = small_key().to_bytes();
    let read_back = SecretKey::from_bytes(&key_bytes).unwrap();
    assert_eq!(read_back.to_bytes(), key_bytes);
    let mut written = [0xff; bitcoin2050_shrincs::params::SECRET_KEY_SIZE_BYTES];
    read_back.write_to(&mut written);
    assert_eq!(written, key_bytes);
    for engine in [Sha256Engine::portable(), Sha256Engine::fastest()] {
        assert!(read_back.is_consistent(engine));
    }
}

/// Any bit changed in the two bytes of the structure. One of them makes 2^26 leaves of 2^10, whose check would take
/// minutes, and none is computed: the structure is not the one of our keys.
#[test]
fn breaking_a_key_of_another_structure_is_refused_without_its_work() {
    let structure = FxmssStructure::new(TreeShape::Balanced, 10).unwrap();
    let key_bytes = generate_keys(&[7; 48], structure).to_bytes();
    let engine = Sha256Engine::fastest();
    let read_back = SecretKey::from_bytes(&key_bytes).unwrap();
    assert!(read_back.is_consistent_with(structure, engine));
    let mut other_structures = 0;
    for bit in 0..16 {
        let mut changed_bytes = key_bytes;
        changed_bytes[STRUCTURE_OFFSET + bit / 8] ^= 1 << (bit % 8);
        match SecretKey::from_bytes(&changed_bytes) {
            Ok(changed_key) => {
                assert!(
                    !changed_key.is_consistent_with(structure, engine),
                    "bit {bit}"
                );
                other_structures += 1;
            }
            Err(error) => assert!(
                matches!(error, KeyError::InvalidFxmssStructure { .. }),
                "bit {bit}: {error}"
            ),
        }
    }
    assert!(other_structures > 1, "{other_structures}");
}

/// A key that nothing has changed, with the depth that is wanted and the other shape.
#[test]
fn breaking_a_good_key_of_the_other_shape_is_not_the_one_wanted() {
    let engine = Sha256Engine::fastest();
    let structures = [TreeShape::Unbalanced, TreeShape::Balanced]
        .map(|shape| FxmssStructure::new(shape, 3).unwrap());
    for (wanted, other) in [
        (structures[0], structures[1]),
        (structures[1], structures[0]),
    ] {
        let good_key = generate_keys(&[7; 48], other);
        assert!(good_key.is_consistent_with(other, engine));
        assert!(!good_key.is_consistent_with(wanted, engine), "{wanted:?}");
    }
}

/// Every counter of the budget has a leaf of its own, and the counters past it have none.
#[test]
fn derived_every_counter_of_the_budget_has_its_own_leaf() {
    for (shape, depth) in [
        (TreeShape::Unbalanced, 1),
        (TreeShape::Unbalanced, 255),
        (TreeShape::Balanced, 1),
        (TreeShape::Balanced, 8),
    ] {
        let structure = FxmssStructure::new(shape, depth).unwrap();
        let budget = structure.signature_budget();
        let leaves: BTreeSet<(u8, u32)> = (0..budget)
            .map(|counter| structure.leaf_for_counter(counter).unwrap())
            .map(|leaf| (leaf.height(), leaf.index()))
            .collect();
        assert_eq!(leaves.len(), usize::try_from(budget).unwrap());
        for counter in [budget, budget + 1, u64::MAX] {
            assert_eq!(structure.leaf_for_counter(counter), None);
        }
    }
}

/// A server looks its customer up by their key: read twice from the same bytes, it is the same one.
#[test]
fn derived_a_public_key_finds_its_owner_in_a_map() {
    let structure = FxmssStructure::new(TreeShape::Unbalanced, 2).unwrap();
    let keys: Vec<PublicKey> = (0..5)
        .map(|value| generate_keys(&[value; 48], structure).public_key())
        .collect();
    let by_hash: HashMap<PublicKey, usize> = keys.iter().copied().zip(0..).collect();
    let by_order: BTreeMap<PublicKey, usize> = keys.iter().copied().zip(0..).collect();
    for (owner, key) in keys.iter().enumerate() {
        let read_again = PublicKey::from_bytes(&key.to_bytes()).unwrap();
        assert_eq!(
            (by_hash[&read_again], by_order[&read_again]),
            (owner, owner)
        );
    }
    let in_order: Vec<_> = by_order.keys().map(PublicKey::to_bytes).collect();
    assert!(in_order.is_sorted());
}

/// A map finds a key among those of the same hash: this looks at the hash itself, and at `<`.
#[test]
fn derived_public_keys_are_hashed_and_compared_by_their_bytes() {
    let structure = FxmssStructure::new(TreeShape::Unbalanced, 2).unwrap();
    let [first, second] = [1, 2].map(|value| generate_keys(&[value; 48], structure).public_key());
    let hash_of = |key: PublicKey| BuildHasherDefault::<DefaultHasher>::default().hash_one(key);
    assert_ne!(hash_of(first), hash_of(second));
    assert_eq!(first < second, first.to_bytes() < second.to_bytes());
    assert_eq!(second < first, second.to_bytes() < first.to_bytes());
}

/// What ends up in a log: the secret key shows none of its bytes, and a signature only its size.
#[test]
fn derived_a_secret_key_never_shows_its_bytes() {
    let secret_key = small_key();
    assert_eq!(format!("{secret_key:?}"), "SecretKey(..)");
    let signature = sign_stateless(b"message", b"", &secret_key, None).unwrap();
    assert_eq!(format!("{signature:?}"), "Signature(5777 bytes)");
}

/// The caller's own copy of a secret, once it is no longer needed.
#[test]
fn passing_the_bytes_given_to_wipe_are_all_zeroes() {
    let mut key_bytes = small_key().to_bytes();
    let mut nothing = [];
    bitcoin2050_shrincs::wipe(&mut key_bytes);
    bitcoin2050_shrincs::wipe(&mut nothing);
    assert_eq!(
        key_bytes,
        [0; bitcoin2050_shrincs::params::SECRET_KEY_SIZE_BYTES]
    );
}
