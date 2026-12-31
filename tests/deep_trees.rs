// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! A tree of more than 16 levels is computed by halves, and a signer does not keep it. The verifier, which knows nothing
//! of this, judges the result.

use bitcoin2050_shrincs::{
    FxmssStructure, KeyError, SecretKey, SignatureKind, Signer, StateRecord, TreeShape,
    generate_keys, sign_stateful, verify,
};

const SEED: [u8; 48] = [0x2a; 48];
/// The first depth where a half has two halves of its own.
const DEPTH: u8 = 18;
const LEAVES_OF_A_HALF: u64 = 1 << (DEPTH - 1);

/// The last leaf of the left half, then the first one of the right half.
#[test]
#[cfg_attr(debug_assertions, ignore = "some minutes without optimisation")]
fn passing_both_halves_of_a_deep_tree_sign() {
    let secret_key = generate_keys(
        &SEED,
        FxmssStructure::new(TreeShape::Balanced, DEPTH).unwrap(),
    );
    let public_key = secret_key.public_key().to_bytes();
    let mut record = StateRecord::new(&secret_key).unwrap();
    for _ in 1..LEAVES_OF_A_HALF {
        record.reserve(&secret_key).unwrap();
    }
    for _ in 0..2 {
        let place = record.reserve(&secret_key).unwrap();
        let signature = sign_stateful(b"message", b"", &secret_key, place).unwrap();
        let verdict = verify(b"message", signature.as_bytes(), b"", &public_key).unwrap();
        assert!(matches!(verdict.kind, SignatureKind::Stateful { .. }));
    }
}

/// The first depth whose tree is too large to keep: a signer checks the key by making it again, and makes the tree again
/// for each signature.
const FIRST_DEPTH_NOT_KEPT: u8 = 17;
/// Where the stateful root starts in the 82 bytes of a secret key.
const STATEFUL_ROOT_OFFSET: usize = 66;

#[test]
#[cfg_attr(debug_assertions, ignore = "some minutes without optimisation")]
fn breaking_a_signer_on_a_tree_too_deep_to_keep_checks_its_key() {
    let structure = FxmssStructure::new(TreeShape::Balanced, FIRST_DEPTH_NOT_KEPT).unwrap();
    let mut changed_bytes = generate_keys(&SEED, structure).to_bytes();
    let true_key = SecretKey::from_bytes(&changed_bytes).unwrap();
    changed_bytes[STATEFUL_ROOT_OFFSET] ^= 1;
    let changed_key = SecretKey::from_bytes(&changed_bytes).unwrap();
    assert_eq!(Signer::new(changed_key).err(), Some(KeyError::Inconsistent));

    let signer = Signer::new(true_key).unwrap();
    let public_key = signer.secret_key().public_key().to_bytes();
    let place = signer.new_state_record().reserve(signer.secret_key());
    let signature = signer
        .sign_stateful(b"message", b"", place.unwrap())
        .unwrap();
    let verdict = verify(b"message", signature.as_bytes(), b"", &public_key).unwrap();
    assert!(matches!(verdict.kind, SignatureKind::Stateful { .. }));
}
