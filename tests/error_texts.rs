// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Every error a caller may log says what went wrong and with which values, and is a standard error.

use std::error::Error;

use bitcoin2050_shrincs::{
    KeyError, Sha256EngineName, SignError, SignatureDecodeError, StateError, VerifyError,
};

/// An error with the sentence that a caller reads.
type ErrorAndText = (Box<dyn Error>, &'static str);

fn errors_of_keys_and_signatures() -> Vec<ErrorAndText> {
    vec![
        (
            Box::new(KeyError::InvalidFxmssStructure {
                shape_byte: 1,
                depth: 33,
            }),
            "SHRINCS key refused: a balanced tree has a depth from 1 to 32, not 33",
        ),
        (
            Box::new(KeyError::SecretKeyLength { length_bytes: 81 }),
            "SHRINCS key refused: a secret key has 82 bytes, not 81",
        ),
        (
            Box::new(KeyError::Inconsistent),
            "SHRINCS key refused: its roots are not those its own seed gives",
        ),
        (
            Box::new(VerifyError::ContextTooLong { length_bytes: 256 }),
            "SHRINCS signature refused: a context has 255 bytes at most, not 256",
        ),
        (
            Box::new(VerifyError::PublicKeyLength { length_bytes: 47 }),
            "this is no SHRINCS public key: one has 48 bytes, not 47",
        ),
        (
            Box::new(VerifyError::WotsCCounterRejected { counter: 7 }),
            "SHRINCS signature refused: the grinding counter 7 does not give the constant sum",
        ),
        (
            Box::new(VerifyError::StatefulRootMismatch),
            "SHRINCS signature refused: it does not lead to the stateful root of the key",
        ),
        (
            Box::new(VerifyError::StatelessRootMismatch),
            "SHRINCS signature refused: it does not lead to the stateless root of the key",
        ),
    ]
}

fn errors_of_signing() -> Vec<ErrorAndText> {
    vec![
        (
            Box::new(SignError::ContextTooLong { length_bytes: 256 }),
            "SHRINCS signing refused: a context has 255 bytes at most, not 256",
        ),
        (
            Box::new(SignError::MessageTooLong { length_bytes: 9 }),
            "SHRINCS signing refused: a message of 9 bytes is too long",
        ),
        (
            Box::new(SignError::WotsCGrindExhausted),
            "SHRINCS signing refused: no counter below 65,536 gives the constant sum",
        ),
        (
            Box::new(SignError::ReservationForAnotherKey),
            "SHRINCS signing refused: the reservation was made for another key",
        ),
        (
            Box::new(SignError::StatefulBudgetSpent { counter: 256 }),
            "SHRINCS signing refused: the key has no stateful signature number 256: sign without state",
        ),
        (
            Box::new(SignError::InconsistentSecretKey),
            "SHRINCS signing refused: the secret key does not lead to its own root: it has changed, or the computation went wrong",
        ),
        (
            Box::new(SignError::ComputationFault),
            "SHRINCS signing refused: the signature did not come out the same twice",
        ),
        (
            Box::new(StateError::Corrupt),
            "SHRINCS state record refused: it is damaged",
        ),
        (
            Box::new(StateError::AnotherKey),
            "SHRINCS state record refused: it belongs to another key",
        ),
        (
            Box::new(StateError::Exhausted { budget: 5 }),
            "SHRINCS state record refused: all 5 stateful signatures of the key are used",
        ),
    ]
}

/// The layouts refused, each with its sentence.
const LAYOUTS_AND_TEXTS: [(SignatureDecodeError, &str); 5] = [
    (SignatureDecodeError::Empty, "it is empty"),
    (
        SignatureDecodeError::StatelessLength { length_bytes: 9 },
        "a stateless signature has 5777 bytes, not 9",
    ),
    (
        SignatureDecodeError::StatefulLengthOutOfRange { length_bytes: 9 },
        "a stateful signature has 548 to 4615 bytes, not 9",
    ),
    (
        SignatureDecodeError::LeafIndexOutOfRange {
            leaf_depth: 2,
            leaf_index: 4,
        },
        "no leaf 4 at the depth 2",
    ),
    (
        SignatureDecodeError::StatefulLengthMismatch {
            length_bytes: 600,
            expected_length_bytes: 564,
        },
        "its first byte asks for 564 bytes, not 600",
    ),
];

#[test]
fn derived_every_error_says_what_went_wrong_with_its_values() {
    let signing = errors_of_signing();
    for (error, text) in errors_of_keys_and_signatures().into_iter().chain(signing) {
        assert_eq!(error.to_string(), text);
    }
}

#[test]
fn derived_a_malformed_signature_gives_the_cause_and_keeps_it() {
    for (cause, text) in LAYOUTS_AND_TEXTS {
        let error = VerifyError::Malformed(cause);
        assert_eq!(
            error.to_string(),
            format!("SHRINCS signature refused: {text}")
        );
        let source = error.source().map(ToString::to_string);
        assert_eq!(source.as_deref(), Some(text));
    }
    assert!(VerifyError::StatefulRootMismatch.source().is_none());
}

/// The names that reports and measurements print.
#[test]
fn derived_an_engine_is_shown_by_its_name() {
    for (engine, name) in [
        (Sha256EngineName::Portable, "portable"),
        (Sha256EngineName::ArmSha2Lanes, "arm-sha2-lanes"),
        (Sha256EngineName::X86ShaNiLanes, "x86-sha-ni-lanes"),
        (Sha256EngineName::X86Avx2Lanes, "x86-avx2-lanes"),
    ] {
        assert_eq!(engine.to_string(), name);
    }
}
