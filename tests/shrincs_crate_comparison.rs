// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The third-party crate `shrincs` 0.2.0, used as a black box, against BIP 363 0.2.0 as
//! we implement it. It follows an earlier text of the BIP (`shrincs-bip@f6ec72bc`).
//! Observed: same keys, same signatures and mutual acceptance up to a leaf
//! depth of 32; from depth 33 on, the crate writes the leaf index on more bytes (up to
//! 8, the earlier text's 64-bit index), so its deepest signatures are 4,619 bytes where
//! the BIP's are at most 4,615, and each side refuses the other's. The BIP text wins.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

use bitcoin2050_shrincs::{
    FxmssStructure, SecretKey, Signature, SignatureDecodeError, VerifyError, generate_keys,
    sign_stateful, sign_stateless, verify,
};
use shrincs::{Keypair, TreeStructure};

mod support;

const SEED: [u8; 48] = [0x42; 48];
const MESSAGE: [u8; 32] = [7; 32];

fn both_keys(structure: [u8; 2]) -> (SecretKey, Keypair) {
    let ours = generate_keys(&SEED, FxmssStructure::from_bytes(structure).unwrap());
    let theirs = shrincs::keygen(&SEED, TreeStructure::from_bytes(structure).unwrap()).unwrap();
    (ours, theirs)
}

fn our_stateful(key: &SecretKey, counter: u64) -> Signature {
    let reservation = support::reservation_at(key, counter);
    sign_stateful(&MESSAGE, b"", key, reservation).unwrap()
}

/// Up to a leaf depth of 32 (unbalanced counter 31), keys and stateful signatures are the
/// same bytes, and each side accepts the other's.
#[test]
fn neutral_shallow_leaves_equal_the_shrincs_crate() {
    for (structure, counter) in [
        ([0, 1], 1),
        ([0, 255], 0),
        ([0, 255], 31),
        ([1, 4], 9),
        ([1, 8], 255),
    ] {
        let (ours, theirs) = both_keys(structure);
        assert_eq!(ours.to_bytes(), theirs.secret);
        assert_eq!(ours.public_key().to_bytes(), theirs.public);
        let our_signature = our_stateful(&ours, counter);
        let their_signature =
            shrincs::sign(&MESSAGE, b"", &theirs.secret, Some(counter), None).unwrap();
        assert_eq!(our_signature.as_bytes(), their_signature.as_bytes());
        assert!(verify(&MESSAGE, their_signature.as_bytes(), b"", &theirs.public).is_ok());
        assert!(shrincs::verify(
            &MESSAGE,
            our_signature.as_bytes(),
            b"",
            &theirs.public
        ));
    }
}

/// The stateless path gives the same bytes on both sides (one key: a stateless signature
/// costs 1.7 million compressions, slow in the unoptimized builds of the gate).
#[test]
fn neutral_stateless_path_equals_the_shrincs_crate() {
    let (ours, theirs) = both_keys([1, 1]);
    let our_stateless = sign_stateless(&MESSAGE, b"", &ours, None).unwrap();
    let their_stateless = shrincs::sign(&MESSAGE, b"", &theirs.secret, None, None).unwrap();
    assert_eq!(our_stateless.as_bytes(), their_stateless.as_bytes());
    assert!(shrincs::verify(
        &MESSAGE,
        our_stateless.as_bytes(),
        b"",
        &theirs.public
    ));
}

/// From a leaf depth of 33 on, the crate's leaf index is one to four bytes wider: we
/// refuse its signatures with the exact length error, and it refuses ours.
#[test]
fn breaking_deep_leaf_signatures_of_the_shrincs_crate_are_refused() {
    let (ours, theirs) = both_keys([0, 255]);
    let cases = [(32_u64, 1064, 1063), (33, 1080, 1079)];
    for (counter, their_length, our_length) in cases {
        let our_signature = our_stateful(&ours, counter);
        let their_signature =
            shrincs::sign(&MESSAGE, b"", &theirs.secret, Some(counter), None).unwrap();
        assert_eq!(
            (their_signature.len(), our_signature.as_bytes().len()),
            (their_length, our_length)
        );
        let expected = SignatureDecodeError::StatefulLengthMismatch {
            length_bytes: their_length,
            expected_length_bytes: our_length,
        };
        let verdict = verify(&MESSAGE, their_signature.as_bytes(), b"", &theirs.public);
        assert_eq!(verdict, Err(VerifyError::Malformed(expected)));
        assert!(!shrincs::verify(
            &MESSAGE,
            our_signature.as_bytes(),
            b"",
            &theirs.public
        ));
    }
    let their_deepest = shrincs::sign(&MESSAGE, b"", &theirs.secret, Some(255), None).unwrap();
    let expected = SignatureDecodeError::StatefulLengthOutOfRange { length_bytes: 4619 };
    let verdict = verify(&MESSAGE, their_deepest.as_bytes(), b"", &theirs.public);
    assert_eq!(verdict, Err(VerifyError::Malformed(expected)));
}
