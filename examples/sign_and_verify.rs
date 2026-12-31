// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Make a key, sign a message without state, check the signature, then change one bit of it.
//!
//! `cargo run --example sign_and_verify`

use std::process::ExitCode;

use bitcoin2050_shrincs::{
    FxmssStructure, TreeShape, VerifyError, generate_keys, params::SEED_SIZE_BYTES, sign_stateless,
    verify, wipe,
};

const MESSAGE: &[u8] = b"a message to sign";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    // 48 random bytes from the operating system: never from a clock or a counter.
    let mut seed = [0; SEED_SIZE_BYTES];
    getrandom::fill(&mut seed)?;
    // 32 short stateful signatures (depth 31), which this example does not use.
    let secret_key = generate_keys(&seed, FxmssStructure::new(TreeShape::Unbalanced, 31)?);
    wipe(&mut seed);
    let public_key = secret_key.public_key().to_bytes();

    let signature = sign_stateless(MESSAGE, b"", &secret_key, None)?;
    println!("signed: {} bytes", signature.as_bytes().len());

    verify(MESSAGE, signature.as_bytes(), b"", &public_key)?;
    println!("checked: the signature is valid");

    let mut changed = signature.as_bytes().to_vec();
    if let Some(last_byte) = changed.last_mut() {
        *last_byte ^= 1;
    }
    match verify(MESSAGE, &changed, b"", &public_key) {
        Err(VerifyError::StatelessRootMismatch) => {
            println!("one bit changed: the signature is refused");
            Ok(())
        }
        other => Err(format!("a changed signature gave {other:?}").into()),
    }
}
