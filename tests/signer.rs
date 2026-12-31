// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! A signer that keeps its trees gives what the functions that keep nothing give.

use bitcoin2050_shrincs::{
    FxmssStructure, KeyError, SecretKey, Sha256Engine, SignError, SignatureKind, Signer,
    StateRecord, TreeShape, generate_keys, sign_stateful, sign_stateless, verify,
};

const SEED: [u8; 48] = [0x2a; 48];
/// Where the roots are in the 82 bytes of a secret key.
const STATELESS_ROOT_OFFSET: usize = 48;
const STATEFUL_ROOT_OFFSET: usize = 66;

fn structure(shape: TreeShape, depth: u8) -> FxmssStructure {
    FxmssStructure::new(shape, depth).unwrap()
}

/// Both shapes, from the smallest tree to one that takes several pieces of work.
fn structures() -> Vec<FxmssStructure> {
    vec![
        structure(TreeShape::Unbalanced, 1),
        structure(TreeShape::Unbalanced, 2),
        structure(TreeShape::Unbalanced, 40),
        structure(TreeShape::Unbalanced, 255),
        structure(TreeShape::Balanced, 1),
        structure(TreeShape::Balanced, 4),
        structure(TreeShape::Balanced, 7),
    ]
}

/// The counters where a path changes its form: the first ones, one in the middle, the last two.
fn counters(budget: u64) -> Vec<u64> {
    let mut counters = vec![0, 1, budget / 2, budget - 2, budget - 1];
    counters.sort_unstable();
    counters.dedup();
    counters
}

/// The record of `key` once `counter` places are used.
fn record_at(key: &SecretKey, first_record: &StateRecord, counter: u64) -> StateRecord {
    let mut record = StateRecord::from_bytes(first_record.to_bytes());
    for _ in 0..counter {
        record.reserve(key).unwrap();
    }
    record
}

#[test]
fn passing_a_signer_gives_signatures_that_verify() {
    for tree in structures() {
        let signer = Signer::new(generate_keys(&SEED, tree)).unwrap();
        let key = signer.secret_key();
        let public_key = key.public_key().to_bytes();
        let mut record = signer.new_state_record();
        let short = signer
            .sign_stateful(b"short", b"ctx", record.reserve(key).unwrap())
            .unwrap();
        let short_verdict = verify(b"short", short.as_bytes(), b"ctx", &public_key).unwrap();
        assert!(matches!(short_verdict.kind, SignatureKind::Stateful { .. }));
        let long = signer.sign_stateless(b"long", b"ctx", None).unwrap();
        let long_verdict = verify(b"long", long.as_bytes(), b"ctx", &public_key).unwrap();
        assert_eq!(long_verdict.kind, SignatureKind::Stateless);
    }
}

/// Every form that a path takes in the tree: the kept nodes give the bytes that a whole computation gives.
#[test]
fn inverse_a_kept_tree_and_a_computed_one_give_the_same_bytes() {
    for tree in structures() {
        let key = generate_keys(&SEED, tree);
        let signer = Signer::new(generate_keys(&SEED, tree)).unwrap();
        let first_record = StateRecord::new(&key).unwrap();
        assert_eq!(
            signer.new_state_record().to_bytes(),
            first_record.to_bytes()
        );
        for counter in counters(tree.signature_budget()) {
            let reserve = || {
                record_at(&key, &first_record, counter)
                    .reserve(&key)
                    .unwrap()
            };
            assert_eq!(
                signer.sign_stateful(b"m", b"", reserve()).unwrap(),
                sign_stateful(b"m", b"", &key, reserve()).unwrap(),
                "{tree:?}, counter {counter}"
            );
        }
    }
}

#[test]
fn inverse_a_stateless_signature_is_the_same_with_the_top_tree_kept() {
    let tree = structure(TreeShape::Unbalanced, 3);
    let signer = Signer::new(generate_keys(&SEED, tree)).unwrap();
    for (message, randomness) in [
        (&b"one"[..], None),
        (b"two", Some(&[7; 16])),
        (b"", Some(&[0; 16])),
    ] {
        assert_eq!(
            signer.sign_stateless(message, b"ctx", randomness).unwrap(),
            sign_stateless(message, b"ctx", signer.secret_key(), randomness).unwrap()
        );
    }
}

/// Each root is compared, whatever the byte that differs, and so is the structure that the key says.
#[test]
fn breaking_a_key_whose_root_has_changed_makes_no_signer() {
    let bytes = generate_keys(&SEED, structure(TreeShape::Unbalanced, 2)).to_bytes();
    for offset in [STATELESS_ROOT_OFFSET, STATEFUL_ROOT_OFFSET] {
        for position in 0..16 {
            let mut changed = bytes;
            changed[offset + position] ^= 1;
            let key = SecretKey::from_bytes(&changed).unwrap();
            assert_eq!(
                Signer::new(key).err(),
                Some(KeyError::Inconsistent),
                "byte {}",
                offset + position
            );
        }
    }
    let mut another_depth = bytes;
    another_depth[STATEFUL_ROOT_OFFSET - 1] = 3;
    let key = SecretKey::from_bytes(&another_depth).unwrap();
    assert_eq!(Signer::new(key).err(), Some(KeyError::Inconsistent));
}

#[test]
fn breaking_the_refusals_are_those_of_the_functions_that_keep_nothing() {
    let tree = structure(TreeShape::Unbalanced, 2);
    let signer = Signer::new(generate_keys(&SEED, tree)).unwrap();
    let other_key = generate_keys(&[0x2b; 48], tree);
    let of_another_key = StateRecord::new(&other_key).unwrap().reserve(&other_key);
    assert_eq!(
        signer.sign_stateful(b"m", b"", of_another_key.unwrap()),
        Err(SignError::ReservationForAnotherKey)
    );
    let too_long = SignError::ContextTooLong { length_bytes: 256 };
    assert_eq!(signer.sign_stateless(b"m", &[0; 256], None), Err(too_long));
    let place = signer.new_state_record().reserve(signer.secret_key());
    assert_eq!(
        signer.sign_stateful(b"m", &[0; 256], place.unwrap()),
        Err(too_long)
    );
}

/// The engine changes no byte, and a signer says nothing of its key when it is printed.
#[test]
fn neutral_the_engine_changes_nothing() {
    let tree = structure(TreeShape::Balanced, 5);
    let signatures = [Sha256Engine::portable(), Sha256Engine::fastest()].map(|engine| {
        let signer = Signer::with_engine(engine, generate_keys(&SEED, tree)).unwrap();
        assert_eq!(format!("{signer:?}"), "Signer(..)");
        let place = signer.new_state_record().reserve(signer.secret_key());
        [
            signer.sign_stateful(b"m", b"", place.unwrap()).unwrap(),
            signer.sign_stateless(b"m", b"", None).unwrap(),
        ]
    });
    assert_eq!(signatures[0], signatures[1]);
}

/// A signer may be shared by several threads: each signature is the one that a single thread gives.
#[test]
fn derived_a_signer_serves_several_threads() {
    let signer = Signer::new(generate_keys(&SEED, structure(TreeShape::Unbalanced, 7))).unwrap();
    let alone = signer.sign_stateless(b"m", b"", None).unwrap();
    std::thread::scope(|scope| {
        let threads: Vec<_> = (0..4)
            .map(|_| scope.spawn(|| signer.sign_stateless(b"m", b"", None).unwrap()))
            .collect();
        for thread in threads {
            assert_eq!(thread.join().unwrap(), alone);
        }
    });
}

/// The stack that the README asks for, given as the system gives it: on Linux, the C library takes its own part of what
/// was asked for. A thread that goes past the end of its stack stops this program.
#[test]
fn passing_the_stack_of_the_readme_is_enough() {
    const STACK_BYTES: usize = 256 * 1024;
    let sign_every_way = || {
        let tree = structure(TreeShape::Unbalanced, 3);
        let key = generate_keys(&SEED, tree);
        assert!(key.is_consistent_with(tree, Sha256Engine::fastest()));
        let mut record = StateRecord::new(&key).unwrap();
        let first_leaf = record.reserve(&key).unwrap();
        sign_stateful(b"m", b"", &key, first_leaf).unwrap();
        sign_stateless(b"m", b"", &key, None).unwrap();
        let second_leaf = record.reserve(&key).unwrap();
        let signer = Signer::new(key).unwrap();
        signer.sign_stateful(b"m", b"", second_leaf).unwrap();
        signer.sign_stateless(b"m", b"", None).unwrap();
    };
    let thread = std::thread::Builder::new().stack_size(STACK_BYTES);
    thread.spawn(sign_every_way).unwrap().join().unwrap();
}
