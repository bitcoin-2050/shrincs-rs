// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The verifier on any input: it never panics, and the portable engine and that of the processor give
//! the same verdict, the same error and the same compression count. The input is
//! `message length (2 bytes) + context length (1 byte, 0 to 255, or 0xFF + 1 for 256) +
//! public key length (1 byte) + message + context + public key + signature`; the seeds
//! may be the signatures of `tests/data/reference-0e04c857.txt` in that layout.

#![no_main]

use bitcoin2050_shrincs::{Sha256Engine, verify_with_engine};
use libfuzzer_sys::fuzz_target;

/// The fields of one input.
struct Case<'input> {
    message: &'input [u8],
    context: &'input [u8],
    public_key: &'input [u8],
    signature: &'input [u8],
}

fn split_case(data: &[u8]) -> Option<Case<'_>> {
    let (&[message_high, message_low, context_length, key_length], rest) =
        data.split_first_chunk::<4>()?;
    let message_length = usize::from(u16::from_be_bytes([message_high, message_low]));
    let (message, rest) = rest.split_at_checked(message_length)?;
    let (context, rest) = rest.split_at_checked(usize::from(context_length))?;
    let (public_key, signature) = rest.split_at_checked(usize::from(key_length))?;
    Some(Case {
        message,
        context,
        public_key,
        signature,
    })
}

fuzz_target!(|data: &[u8]| {
    let Some(case) = split_case(data) else {
        return;
    };
    let verdicts = [Sha256Engine::portable(), Sha256Engine::fastest()].map(|engine| {
        verify_with_engine(
            engine,
            case.message,
            case.signature,
            case.context,
            case.public_key,
        )
    });
    let [portable, fastest] = verdicts;
    assert_eq!(portable, fastest, "the engines disagree");
});
