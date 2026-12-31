// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! A signer that keeps its state on disk: write the state, then sign.
//!
//! `cargo run --example stateful_signer -- <folder> <message>`
//!
//! The first run makes a key in the folder. Each run then uses up one leaf of the key: it takes the
//! lock, reserves the next leaf, stores the record so that it survives a crash, and only then signs.
//! The key is stored in clear, readable by its owner only: a real signer encrypts it.
//!
//! `store.rs` keeps the state, and `signer.rs` signs with it: copy both.

mod signer;
mod store;

use std::path::Path;
use std::process::ExitCode;

use signer::{SignedMessage, sign_one};

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [folder, message] = arguments.as_slice() else {
        eprintln!("usage: stateful_signer <folder> <message>");
        return ExitCode::FAILURE;
    };
    let printed = sign_one(Path::new(folder), message.as_bytes()).and_then(|signed| print(&signed));
    match printed {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn print(signed: &SignedMessage) -> Result<(), Box<dyn std::error::Error>> {
    let signature = signed.signature.as_bytes();
    println!("leaf {}, {} bytes", signed.leaf_number, signature.len());
    println!("public_key {}", hexadecimal(&signed.public_key)?);
    println!("signature {}", hexadecimal(signature)?);
    Ok(())
}

fn hexadecimal(bytes: &[u8]) -> Result<String, std::fmt::Error> {
    use std::fmt::Write as _;
    let mut text = String::with_capacity(2 * bytes.len());
    for byte in bytes {
        write!(text, "{byte:02x}")?;
    }
    Ok(text)
}
