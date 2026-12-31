// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Inputs the fuzzers kept, now permanent tests. Each is judged the same by both engines, with its
//! exact verdict, and quickly.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

mod support;

use std::time::{Duration, Instant};

use bitcoin2050_shrincs::{Sha256Engine, VerifyError, verify_with_engine};
use support::vector_path;

/// Splits a `verify_engines` input: message length (2 bytes), context length, key
/// length, then the four fields.
fn split_fuzz_input(data: &[u8]) -> (&[u8], &[u8], &[u8], &[u8]) {
    let message_length = usize::from(u16::from_be_bytes([data[0], data[1]]));
    let context_length = usize::from(data[2]);
    let key_length = usize::from(data[3]);
    let (message, rest) = data[4..].split_at(message_length);
    let (context, rest) = rest.split_at(context_length);
    let (public_key, signature) = rest.split_at(key_length);
    (message, context, public_key, signature)
}

/// A fuzzing session stopped on this stateless signature with a 395-second "timeout": the machine's
/// load was above 110 and the fuzzer ran at `nice 19`. The input itself is refused in well under a
/// second by both engines.
#[test]
fn derived_a_kept_timeout_input_is_refused_at_once_by_both_engines() {
    let data = std::fs::read(vector_path(
        "fuzz/timeout-67561ab7c2b286a7fc7c61dbe7324d1234e97ae3",
    ))
    .unwrap();
    let (message, context, public_key, signature) = split_fuzz_input(&data);
    let start = Instant::now();
    let portable = verify_with_engine(
        Sha256Engine::portable(),
        message,
        signature,
        context,
        public_key,
    );
    let fastest = verify_with_engine(
        Sha256Engine::fastest(),
        message,
        signature,
        context,
        public_key,
    );
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "took {:?}",
        start.elapsed()
    );
    assert_eq!(portable, fastest);
    assert_eq!(fastest, Err(VerifyError::StatelessRootMismatch));
}
