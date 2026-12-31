// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Our key generation and signatures, byte for byte against the BIP 363 reference
//! (`tests/data/signing-0e04c857.txt`).

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

mod support;

use bitcoin2050_shrincs::{FxmssStructure, generate_keys, sign_stateful, sign_stateless, verify};
use support::{decode_hex, reservation_at, vector_path};

struct SigningVector {
    seed: [u8; 48],
    structure: [u8; 2],
    counter: Option<u64>,
    opt_rand: Option<[u8; 16]>,
    message: Vec<u8>,
    context: Vec<u8>,
    secret_key: Vec<u8>,
    public_key: Vec<u8>,
    signature: Vec<u8>,
}

fn signing_vectors() -> Vec<SigningVector> {
    let text = std::fs::read_to_string(vector_path("signing-0e04c857.txt")).unwrap();
    let mut vectors = Vec::new();
    for line in text.lines().filter(|line| !line.starts_with('#')) {
        let fields: Vec<&str> = line.split(' ').collect();
        assert_eq!(fields.len(), 9, "{line}");
        vectors.push(SigningVector {
            seed: decode_hex(fields[0]).try_into().unwrap(),
            structure: decode_hex(fields[1]).try_into().unwrap(),
            counter: (fields[2] != "-").then(|| fields[2].parse().unwrap()),
            opt_rand: (fields[3] != "-").then(|| decode_hex(fields[3]).try_into().unwrap()),
            message: decode_hex(fields[4]),
            context: decode_hex(fields[5]),
            secret_key: decode_hex(fields[6]),
            public_key: decode_hex(fields[7]),
            signature: decode_hex(fields[8]),
        });
    }
    vectors
}

/// The same seed and structure give the reference's secret and public keys.
#[test]
fn passing_key_generation_equals_the_reference() {
    for vector in signing_vectors() {
        let structure = FxmssStructure::from_bytes(vector.structure).unwrap();
        let secret_key = generate_keys(&vector.seed, structure);
        assert_eq!(secret_key.to_bytes().to_vec(), vector.secret_key);
        assert_eq!(
            secret_key.public_key().to_bytes().to_vec(),
            vector.public_key
        );
    }
}

/// The same inputs give the reference's signature, byte for byte, on both paths; a
/// counter past the budget falls back to the stateless path, as `shrincs_sign` does.
#[test]
fn inverse_our_signatures_equal_the_reference_and_verify() {
    for vector in signing_vectors() {
        let structure = FxmssStructure::from_bytes(vector.structure).unwrap();
        let secret_key = generate_keys(&vector.seed, structure);
        let leaf = vector
            .counter
            .and_then(|counter| structure.leaf_for_counter(counter));
        let signature = match (leaf, vector.counter) {
            (Some(_), Some(counter)) => {
                let reservation = reservation_at(&secret_key, counter);
                sign_stateful(&vector.message, &vector.context, &secret_key, reservation).unwrap()
            }
            _ => sign_stateless(
                &vector.message,
                &vector.context,
                &secret_key,
                vector.opt_rand.as_ref(),
            )
            .unwrap(),
        };
        assert_eq!(
            signature.as_bytes(),
            vector.signature.as_slice(),
            "counter {:?}",
            vector.counter
        );
        verify(
            &vector.message,
            signature.as_bytes(),
            &vector.context,
            &vector.public_key,
        )
        .unwrap();
    }
}
