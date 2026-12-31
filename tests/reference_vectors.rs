// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The signatures made by the BIP 363 reference (`tests/data/`) against our verifier, on every
//! engine.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]
mod support;

use bitcoin2050_shrincs::{Sha256Engine, SignatureKind, verify_with_engine};
use support::reference_vectors;

fn engines() -> Vec<Sha256Engine> {
    vec![Sha256Engine::portable(), Sha256Engine::fastest()]
}

/// Every reference signature is accepted, on the path its indicator names.
#[test]
fn passing_every_reference_signature_is_accepted() {
    let vectors = reference_vectors();
    assert!(
        vectors.len() >= 100,
        "the vector file has {} lines",
        vectors.len()
    );
    for vector in &vectors {
        assert!(vector.expected_accepted);
        for engine in engines() {
            let verified = verify_with_engine(
                engine,
                &vector.message,
                &vector.signature,
                &vector.context,
                &vector.public_key,
            )
            .unwrap_or_else(|error| panic!("{}: {error:?} ({})", vector.label, engine.name()));
            let expected_kind = if vector.label.starts_with("stateless") {
                SignatureKind::Stateless
            } else {
                SignatureKind::Stateful {
                    leaf_height: vector.signature[0],
                }
            };
            assert_eq!(verified.kind, expected_kind, "{}", vector.label);
        }
    }
}
