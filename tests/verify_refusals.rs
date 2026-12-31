// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Every malformed or forged input is refused, each with its exact error (BIP 363,
//! `shrincs_verify`), starting from valid reference signatures.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]
mod support;

use bitcoin2050_shrincs::params::MAX_MESSAGE_SIZE_BYTES;
use bitcoin2050_shrincs::{PublicKey, SignatureDecodeError, VerifyError, verify};
use sha2::{Digest as _, Sha256};
use support::{ReferenceVector, reference_vectors};

const STATELESS_LENGTH: usize = 5777;
const STATEFUL_MIN_LENGTH: usize = 548;
const STATEFUL_MAX_LENGTH: usize = 4615;

/// The first vector of a path whose context can still grow and whose authentication
/// path has more than one node, so that every mutation below stays in range.
fn first_vector(label_prefix: &str) -> ReferenceVector {
    reference_vectors()
        .into_iter()
        .find(|vector| {
            let has_short_context = vector.context.len() < 255;
            let has_long_path = vector.signature[0] != 254;
            vector.label.starts_with(label_prefix) && has_short_context && has_long_path
        })
        .unwrap()
}

fn verify_vector(vector: &ReferenceVector) -> Result<(), VerifyError> {
    verify(
        &vector.message,
        &vector.signature,
        &vector.context,
        &vector.public_key,
    )
    .map(|_| ())
}

fn stateful_vector() -> ReferenceVector {
    first_vector("stateful-")
}

fn stateless_vector() -> ReferenceVector {
    first_vector("stateless-")
}

#[test]
fn breaking_context_of_256_bytes_is_refused() {
    let mut vector = stateless_vector();
    vector.context = vec![0; 256];
    assert_eq!(
        verify_vector(&vector),
        Err(VerifyError::ContextTooLong { length_bytes: 256 })
    );
}

#[test]
fn breaking_public_key_of_wrong_length_is_refused() {
    for length_bytes in [0, 47, 49] {
        let mut vector = stateful_vector();
        vector.public_key.resize(length_bytes, 0);
        assert_eq!(
            verify_vector(&vector),
            Err(VerifyError::PublicKeyLength { length_bytes })
        );
    }
}

/// A key is read before any signature: its refusal does not speak of one.
#[test]
fn breaking_a_key_cut_short_is_refused_as_a_key_not_as_a_signature() {
    let whole_key = stateful_vector().public_key;
    for length_bytes in [0, 47] {
        let refusal = PublicKey::from_bytes(&whole_key[..length_bytes]).unwrap_err();
        assert_eq!(
            refusal.to_string(),
            format!("this is no SHRINCS public key: one has 48 bytes, not {length_bytes}")
        );
    }
}

#[test]
fn breaking_empty_signature_is_refused() {
    let mut vector = stateful_vector();
    vector.signature.clear();
    let expected = VerifyError::Malformed(SignatureDecodeError::Empty);
    assert_eq!(verify_vector(&vector), Err(expected));
}

#[test]
fn breaking_stateless_signature_of_wrong_length_is_refused() {
    for length_bytes in [1, STATELESS_LENGTH - 1, STATELESS_LENGTH + 1] {
        let mut vector = stateless_vector();
        vector.signature.resize(length_bytes, 0);
        let expected = SignatureDecodeError::StatelessLength { length_bytes };
        assert_eq!(
            verify_vector(&vector),
            Err(VerifyError::Malformed(expected))
        );
    }
}

#[test]
fn breaking_stateful_signature_outside_the_length_range_is_refused() {
    for length_bytes in [
        1,
        STATEFUL_MIN_LENGTH - 1,
        STATEFUL_MAX_LENGTH + 1,
        STATELESS_LENGTH,
    ] {
        let mut vector = stateful_vector();
        vector.signature.resize(length_bytes, 0);
        let expected = SignatureDecodeError::StatefulLengthOutOfRange { length_bytes };
        assert_eq!(
            verify_vector(&vector),
            Err(VerifyError::Malformed(expected))
        );
    }
}

/// At depth 1 the only indexes are 0 and 1; at depth 9, below 512.
#[test]
fn breaking_leaf_index_beyond_the_depth_is_refused() {
    let cases = [
        (254_u8, 1_usize, 2_u32),
        (254, 1, 255),
        (246, 2, 512),
        (246, 2, 65_535),
    ];
    for (indicator, index_size_bytes, leaf_index) in cases {
        let mut signature = vec![0; STATEFUL_MIN_LENGTH + 16 * 8 + 1];
        signature[0] = indicator;
        let index_bytes = leaf_index.to_be_bytes();
        signature[17..17 + index_size_bytes].copy_from_slice(&index_bytes[4 - index_size_bytes..]);
        let mut vector = stateful_vector();
        vector.signature = signature;
        let leaf_depth = 255 - indicator;
        let expected = SignatureDecodeError::LeafIndexOutOfRange {
            leaf_depth,
            leaf_index,
        };
        assert_eq!(
            verify_vector(&vector),
            Err(VerifyError::Malformed(expected))
        );
    }
}

/// One node too many or too few for the depth the indicator gives.
#[test]
fn breaking_authentication_path_of_wrong_length_is_refused() {
    let vector = stateful_vector();
    let valid_length = vector.signature.len();
    for length_bytes in [valid_length + 16, valid_length - 16, valid_length + 1] {
        let mut changed = vector.clone();
        changed.signature.resize(length_bytes, 0);
        let expected = SignatureDecodeError::StatefulLengthMismatch {
            length_bytes,
            expected_length_bytes: valid_length,
        };
        assert_eq!(
            verify_vector(&changed),
            Err(VerifyError::Malformed(expected))
        );
    }
}

/// `H_msg_sf` and `H_grind` written again here from the BIP's one-line definitions, on
/// `RustCrypto`'s SHA-256: an independent judge of which counters reach the constant sum.
fn reaches_constant_sum(vector: &ReferenceVector, counter: u16) -> bool {
    let signature = &vector.signature;
    let leaf_height = signature[0];
    let leaf_depth = 255 - u32::from(leaf_height);
    let index_size = usize::try_from(leaf_depth.min(32).div_ceil(8)).unwrap();
    let mut index_bytes = [0; 8];
    index_bytes[8 - index_size..].copy_from_slice(&signature[17..17 + index_size]);
    let leaf = [&[leaf_height][..], &index_bytes].concat();
    let (pk_seed, roots) = vector.public_key.split_at(16);
    let (stateless_root, stateful_root) = roots.split_at(16);
    let randomizer = &signature[1..17];
    let context_length = u8::try_from(vector.context.len()).unwrap();
    let bound = [
        &[0, context_length][..],
        &vector.context,
        stateless_root,
        &vector.message,
    ]
    .concat();
    let inner = Sha256::digest([randomizer, pk_seed, stateful_root, &leaf, &bound].concat());
    let digest = Sha256::digest([randomizer, pk_seed, &inner, &leaf].concat());
    let grind_address = [&leaf[..], &[22]].concat();
    let seed_block = [pk_seed, &[0; 48]].concat();
    let input = [
        &seed_block[..],
        &grind_address,
        &digest,
        &[0; 8],
        &counter.to_be_bytes(),
    ]
    .concat();
    let grind_hash = Sha256::digest(input);
    let nibble_sum: u32 = grind_hash[..16]
        .iter()
        .map(|byte| u32::from(byte >> 4) + u32::from(byte & 0x0f))
        .sum();
    nibble_sum == 240
}

#[test]
fn breaking_counter_that_misses_the_constant_sum_is_refused() {
    let vector = stateful_vector();
    let counter_offset =
        vector.signature.len() - 16 * (255 - usize::from(vector.signature[0])) - 514;
    let valid_counter = u16::from_be_bytes([
        vector.signature[counter_offset],
        vector.signature[counter_offset + 1],
    ]);
    assert!(reaches_constant_sum(&vector, valid_counter));
    let rejected_counter = (0..=u16::MAX)
        .find(|counter| !reaches_constant_sum(&vector, *counter))
        .unwrap();
    let mut changed = vector.clone();
    changed.signature[counter_offset..counter_offset + 2]
        .copy_from_slice(&rejected_counter.to_be_bytes());
    let expected = VerifyError::WotsCCounterRejected {
        counter: rejected_counter,
    };
    assert_eq!(verify_vector(&changed), Err(expected));
}

#[test]
fn breaking_changed_authentication_node_is_refused_by_the_stateful_root() {
    let mut vector = stateful_vector();
    let last = vector.signature.len() - 1;
    vector.signature[last] ^= 0x01;
    assert_eq!(
        verify_vector(&vector),
        Err(VerifyError::StatefulRootMismatch)
    );
}

#[test]
fn breaking_changed_fors_preimage_is_refused_by_the_stateless_root() {
    let mut vector = stateless_vector();
    vector.signature[1 + 16] ^= 0x80;
    assert_eq!(
        verify_vector(&vector),
        Err(VerifyError::StatelessRootMismatch)
    );
}

/// The context is bound on both paths, and the stateless path also binds `sf_root`.
#[test]
fn breaking_other_context_or_other_stateful_root_is_refused_on_the_stateless_path() {
    let vector = stateless_vector();
    let mut other_context = vector.clone();
    other_context.context.push(0);
    assert_eq!(
        verify_vector(&other_context),
        Err(VerifyError::StatelessRootMismatch)
    );
    let mut other_stateful_root = vector;
    other_stateful_root.public_key[47] ^= 1;
    assert_eq!(
        verify_vector(&other_stateful_root),
        Err(VerifyError::StatelessRootMismatch)
    );
}

/// The same public key, read then written, is the same 48 bytes.
#[test]
fn inverse_public_key_read_then_written_is_unchanged() {
    let vector = stateful_vector();
    let public_key = PublicKey::from_bytes(&vector.public_key).unwrap();
    assert_eq!(public_key.to_bytes().to_vec(), vector.public_key);
}

const NOT_THIS_ONE: &str =
    "this signature is not that of this message, in this context, by this key";

/// Another message, another context, another key: the step where each fails differs, and what it means does not.
#[test]
fn derived_whatever_differs_the_refusal_says_the_same_in_words() {
    for vector in [stateful_vector(), stateless_vector()] {
        let mut another_message = vector.clone();
        another_message.message.push(0);
        let mut another_context = vector.clone();
        another_context.context.push(0);
        let mut another_key = vector.clone();
        another_key.public_key[47] ^= 1;
        for changed in [another_message, another_context, another_key] {
            let refusal = verify_vector(&changed).unwrap_err();
            assert_eq!(
                refusal.explanation(),
                NOT_THIS_ONE,
                "{}: {refusal}",
                vector.label
            );
        }
    }
}

/// What is not a signature, or not a key, is said to be so: nobody then looks for another message.
#[test]
fn neutral_what_is_no_signature_is_not_said_to_be_that_of_something_else() {
    let mut cut = stateful_vector();
    cut.signature.truncate(100);
    let mut short_key = stateful_vector();
    short_key.public_key.pop();
    let mut long_context = stateful_vector();
    long_context.context = vec![0; 256];

    let explained = [cut, short_key, long_context]
        .map(|vector| verify_vector(&vector).unwrap_err().explanation());

    assert_eq!(
        explained,
        [
            "this is not a whole signature: it was cut, damaged, or is something else",
            "this is not a public key: one has 48 bytes",
            "the context is longer than 255 bytes",
        ]
    );
    let too_long = VerifyError::MessageTooLong {
        length_bytes: u64::MAX,
    };
    assert_eq!(
        too_long.explanation(),
        "the message is too long to be signed"
    );
}

/// "Maximum Message Length", `2**61 - 384` bytes: no computer holds such a message, so the limit is read and not tried.
#[test]
fn derived_the_longest_message_is_the_one_of_the_standard() {
    assert_eq!(MAX_MESSAGE_SIZE_BYTES, 2_305_843_009_213_693_568);
}
