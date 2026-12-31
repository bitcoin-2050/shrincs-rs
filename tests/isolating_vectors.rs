// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! One test per check of the verifier, on signatures in which that check decides alone
//! (`tests/data/isolating-dfc4508.txt`). A signature changed at random fails several checks at once: a
//! verifier that compares half of a root still refuses it.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]
mod support;

use bitcoin2050_shrincs::{Sha256Engine, SignatureDecodeError, VerifyError, verify_with_engine};
use support::{ReferenceVector, decode_hex, vector_path};

/// What the file says of a signature: accepted, or the check that refuses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Accepted,
    Counter,
    StatefulRoot,
    StatelessRoot,
    IndexRange,
    Context,
    Length,
}

impl Verdict {
    fn from_word(word: &str) -> Verdict {
        match word {
            "accepted" => Verdict::Accepted,
            "counter" => Verdict::Counter,
            "stateful-root" => Verdict::StatefulRoot,
            "stateless-root" => Verdict::StatelessRoot,
            "index-range" => Verdict::IndexRange,
            "context" => Verdict::Context,
            "length" => Verdict::Length,
            _ => panic!("unknown verdict {word}"),
        }
    }

    fn from_result(result: Result<(), VerifyError>) -> Verdict {
        match result {
            Ok(()) => Verdict::Accepted,
            Err(VerifyError::WotsCCounterRejected { .. }) => Verdict::Counter,
            Err(VerifyError::StatefulRootMismatch) => Verdict::StatefulRoot,
            Err(VerifyError::StatelessRootMismatch) => Verdict::StatelessRoot,
            Err(VerifyError::ContextTooLong { length_bytes: 256 }) => Verdict::Context,
            Err(VerifyError::Malformed(SignatureDecodeError::LeafIndexOutOfRange { .. })) => {
                Verdict::IndexRange
            }
            Err(VerifyError::Malformed(
                SignatureDecodeError::StatefulLengthMismatch { .. }
                | SignatureDecodeError::StatelessLength { .. },
            )) => Verdict::Length,
            Err(error) => panic!("a refusal no vector of the file is made for: {error:?}"),
        }
    }
}

struct IsolatingVector {
    verdict: Verdict,
    vector: ReferenceVector,
}

fn isolating_vectors() -> Vec<IsolatingVector> {
    let text = std::fs::read_to_string(vector_path("isolating-dfc4508.txt")).unwrap();
    let mut vectors = Vec::new();
    for line in text.lines().filter(|line| !line.starts_with('#')) {
        let fields: Vec<&str> = line.split(' ').collect();
        assert_eq!(fields.len(), 6, "{line}");
        let verdict = Verdict::from_word(fields[1]);
        vectors.push(IsolatingVector {
            verdict,
            vector: ReferenceVector {
                label: fields[0].to_owned(),
                expected_accepted: verdict == Verdict::Accepted,
                message: decode_hex(fields[2]),
                context: decode_hex(fields[3]),
                public_key: decode_hex(fields[4]),
                signature: decode_hex(fields[5]),
            },
        });
    }
    vectors
}

fn verdict_of(engine: Sha256Engine, vector: &ReferenceVector) -> Verdict {
    let result = verify_with_engine(
        engine,
        &vector.message,
        &vector.signature,
        &vector.context,
        &vector.public_key,
    );
    Verdict::from_result(result.map(|_| ()))
}

/// Every vector whose label starts with `label_prefix`, on every engine: there are `expected_count`
/// of them, and each gets `expected_verdict`.
#[track_caller]
fn check_isolating(label_prefix: &str, expected_count: usize, expected_verdict: Verdict) {
    let vectors = isolating_vectors();
    let matching: Vec<&IsolatingVector> = vectors
        .iter()
        .filter(|isolating| isolating.vector.label.starts_with(label_prefix))
        .collect();
    assert_eq!(matching.len(), expected_count, "{label_prefix}");
    for isolating in matching {
        assert_eq!(isolating.verdict, expected_verdict);
        for engine in [Sha256Engine::portable(), Sha256Engine::fastest()] {
            let verdict = verdict_of(engine, &isolating.vector);
            assert_eq!(verdict, expected_verdict, "{}", isolating.vector.label);
        }
    }
}

/// The signatures the others are made from: with nothing wrong, they are accepted.
#[test]
fn passing_the_isolating_signatures_without_a_fault_are_accepted() {
    check_isolating("stateful-valid", 1, Verdict::Accepted);
    check_isolating("stateless-valid", 1, Verdict::Accepted);
}

/// The counter has two bytes, and the verifier takes any counter that reaches the sum: the smallest one
/// is the signer's rule.
#[test]
fn passing_a_counter_above_255_or_not_the_smallest_is_accepted() {
    check_isolating("stateful-counter-above-255", 1, Verdict::Accepted);
    check_isolating("stateful-counter-not-the-smallest", 1, Verdict::Accepted);
}

/// The largest index of its depth, up to `2**32 - 1`, and an index that no tree of this crate has.
#[test]
fn passing_every_leaf_index_that_fits_its_depth_is_accepted() {
    for label in [
        "stateful-depth-8-index-255",
        "stateful-depth-9-index-511",
        "stateful-depth-31-index-2147483647",
        "stateful-depth-32-index-4294967295",
        "stateful-depth-33-index-4294967295",
        "stateful-depth-40-index-2",
        "stateful-depth-255-index-4294967295",
    ] {
        check_isolating(label, 1, Verdict::Accepted);
    }
}

#[test]
fn passing_a_context_of_255_bytes_is_accepted() {
    check_isolating("stateful-context-of-255-bytes", 1, Verdict::Accepted);
}

/// All 16 bytes of the stateful root count, one at a time and two at a time.
#[test]
fn breaking_a_stateful_root_that_differs_in_any_byte_is_refused() {
    check_isolating("stateful-root-differs-at-byte-", 16, Verdict::StatefulRoot);
    check_isolating(
        "stateful-root-differs-in-both-halves",
        1,
        Verdict::StatefulRoot,
    );
}

/// The same for the stateless root. The signer refuses a key whose root has changed, so the test of the same
/// name in `src/sign.rs` makes the sixteen signatures, one for each byte.
#[test]
fn breaking_a_stateless_root_that_differs_in_any_byte_is_refused() {
    check_isolating("stateless-root-differs-at-byte-", 2, Verdict::StatelessRoot);
    check_isolating(
        "stateless-root-differs-in-both-halves",
        1,
        Verdict::StatelessRoot,
    );
}

/// Bytes, not a string: a zero byte does not end the comparison.
#[test]
fn breaking_a_root_that_differs_after_a_zero_byte_is_refused() {
    check_isolating(
        "stateful-root-differs-after-a-zero-byte",
        1,
        Verdict::StatefulRoot,
    );
    check_isolating(
        "stateless-root-differs-after-a-zero-byte",
        1,
        Verdict::StatelessRoot,
    );
}

/// Each path has its own root: leading to the other one of the key is not enough.
#[test]
fn breaking_a_signature_that_leads_to_the_other_root_is_refused() {
    check_isolating(
        "stateful-climb-gives-the-other-root",
        1,
        Verdict::StatefulRoot,
    );
    check_isolating(
        "stateless-climb-gives-the-other-root",
        1,
        Verdict::StatelessRoot,
    );
}

/// A root of zeros is how a signer shows that it does not use a path (BIP 363, "Disabling a Signing
/// Component"). On that path it accepts nothing, whatever else is wrong.
#[test]
fn breaking_a_root_of_zeros_accepts_nothing_on_its_path() {
    for (label, verdict) in [
        (
            "stateful-zero-stateful-root-valid-climb",
            Verdict::StatefulRoot,
        ),
        (
            "stateful-zero-stateful-root-digit-sum-241",
            Verdict::Counter,
        ),
        (
            "stateful-zero-stateful-root-index-out-of-range",
            Verdict::IndexRange,
        ),
        ("stateless-zero-stateless-root", Verdict::StatelessRoot),
    ] {
        check_isolating(label, 1, verdict);
    }
}

/// And it changes nothing for the other path.
#[test]
fn neutral_a_root_of_zeros_on_the_other_path_is_accepted() {
    check_isolating("stateful-zero-stateless-root", 1, Verdict::Accepted);
    check_isolating("stateless-zero-stateful-root", 1, Verdict::Accepted);
}

/// 239 and 241, with chains that reach their ends: only the sum is wrong.
#[test]
fn breaking_digit_sums_next_to_240_are_refused() {
    check_isolating("stateful-digit-sum-239", 1, Verdict::Counter);
    check_isolating("stateful-digit-sum-241", 1, Verdict::Counter);
}

/// The first index past each depth, under a root that this index leads to: only its range is wrong.
#[test]
fn breaking_the_first_leaf_index_past_the_depth_is_refused() {
    for depth in [1, 7, 9, 31] {
        let label = format!("stateful-depth-{depth}-index-out-of-range");
        check_isolating(&label, 1, Verdict::IndexRange);
    }
}

/// 256 written on one byte is 0: only the check of the length refuses these.
#[test]
fn breaking_a_context_whose_length_wraps_to_zero_is_refused() {
    check_isolating("stateful-context-of-256-bytes", 1, Verdict::Context);
    check_isolating("stateless-context-of-256-bytes", 1, Verdict::Context);
}

#[test]
fn breaking_one_byte_after_a_valid_signature_is_refused() {
    check_isolating("stateful-trailing-byte", 1, Verdict::Length);
    check_isolating("stateless-trailing-byte", 1, Verdict::Length);
}

/// The whole file, so that no line is left out of the tests above.
#[test]
fn derived_every_isolating_vector_gets_the_verdict_of_the_file() {
    let vectors = isolating_vectors();
    assert_eq!(vectors.len(), 52);
    let mut accepted_count = 0;
    for IsolatingVector { verdict, vector } in &vectors {
        let given = verdict_of(Sha256Engine::portable(), vector);
        assert_eq!(given, *verdict, "{}", vector.label);
        accepted_count += u32::from(given == Verdict::Accepted);
    }
    assert_eq!(accepted_count, 14);
}
