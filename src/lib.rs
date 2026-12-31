// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! SHRINCS, the hash-based signatures of [BIP 363], version 0.2.0 (`SHRINCS/shrincs-bip@dfc4508`), made
//! to resist quantum computers: their security rests on SHA-256 alone.
//!
//! A key signs in two ways. A stateful signature is short, but each one uses up a leaf of the key:
//! two messages signed with the same leaf let anyone forge. A stateless signature is 5,777 bytes and
//! needs no memory of what was signed before.
//!
//! ```
//! use bitcoin2050_shrincs::{FxmssStructure, TreeShape, generate_keys, sign_stateless, verify};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let seed = [7; 48]; // 48 bytes of the operating system's random generator
//! let structure = FxmssStructure::new(TreeShape::Unbalanced, 255)?;
//! let secret_key = generate_keys(&seed, structure);
//!
//! let signature = sign_stateless(b"a message", b"", &secret_key, None)?;
//! let public_key = secret_key.public_key().to_bytes();
//! verify(b"a message", signature.as_bytes(), b"", &public_key)?;
//! # Ok(())
//! # }
//! ```
//!
//! To sign with a state: [`StateRecord::reserve`] moves the counter forward, **you store the
//! record** so that it survives a crash, and only then [`sign_stateful`] signs with the
//! [`StateReservation`]. A reservation is neither `Clone` nor `Copy`, and signing takes it by
//! value: it signs once.
//!
//! ```compile_fail
//! # use bitcoin2050_shrincs::{FxmssStructure, StateRecord, TreeShape, generate_keys, sign_stateful};
//! # let secret_key = generate_keys(&[7; 48], FxmssStructure::new(TreeShape::Unbalanced, 3).unwrap());
//! # let mut record = StateRecord::new(&secret_key).unwrap();
//! let reservation = record.reserve(&secret_key).unwrap();
//! let first = sign_stateful(b"one", b"", &secret_key, reservation);
//! let second = sign_stateful(b"two", b"", &secret_key, reservation); // refused by the compiler
//! ```
//!
//! Secrets: before they return, the functions that touch the secret key zero their copies of it, then
//! the registers of the processor, then overwrite the 176 KiB of stack below them; give the thread that
//! calls them 256 KiB of stack. The two secret seeds of a [`SecretKey`] live on the heap, zeroed when it
//! is dropped: moving a key copies a pointer, never the seeds. The caller's own copies and the memory
//! that the system writes to swap are out of reach of any library.
//!
//! A program that signs often keeps the trees of its key in a [`Signer`].
//!
//! The crate has no dependency, and reads and writes no file. It puts on the heap the 32 secret bytes of each key,
//! and, while it makes a key or signs, nodes of its trees, which are public. To verify takes none. A [`Signature`]
//! is held in place, in 5,792 bytes whatever its length. To keep many short ones, keep
//! `signature.as_bytes().to_vec()`.
//!
//! The default build needs no operating system, only an allocator: it is `no_std`. The features below ask the
//! processor what it can do, which takes the standard library.
//!
//! The default build holds no `unsafe` code: it forbids it.
//! The feature `arm-sha2` adds the SHA-2 instructions of 64-bit ARM processors, and `x86-sha-ni`
//! those of x86-64 ones, each with two `unsafe` calls into them. The feature `x86-avx2` brings `x86-sha-ni`, and
//! computes eight hashes at once with AVX2 on a processor that lacks the SHA instructions: one `unsafe` call more. The
//! processor is asked at run time what it has, so all of them can be on everywhere. The feature `parallel` makes keys
//! and signatures on all the cores of the processor, and gives the same bytes.
//!
//! [BIP 363]: https://github.com/SHRINCS/shrincs-bip/blob/dfc4508/SHRINCS.md

#![cfg_attr(
    not(any(feature = "arm-sha2", feature = "x86-sha-ni")),
    forbid(unsafe_code)
)]
#![cfg_attr(
    not(any(
        test,
        feature = "arm-sha2",
        feature = "x86-sha-ni",
        feature = "parallel"
    )),
    no_std
)]

extern crate alloc;
/// The files of the crate say `std`: without a system, they get the part of it that needs none.
#[cfg(not(any(
    test,
    feature = "arm-sha2",
    feature = "x86-sha-ni",
    feature = "parallel"
)))]
extern crate core as std;

mod address;
#[cfg(all(
    feature = "arm-sha2",
    target_arch = "aarch64",
    target_endian = "little"
))]
mod arm_hashes;
#[cfg(all(
    feature = "arm-sha2",
    target_arch = "aarch64",
    target_endian = "little"
))]
mod arm_tweakable;
#[cfg(all(
    feature = "arm-sha2",
    target_arch = "aarch64",
    target_endian = "little"
))]
mod arm_vectors;
#[cfg(all(feature = "x86-avx2", target_arch = "x86_64"))]
mod avx2_hashes;
#[cfg(all(feature = "x86-avx2", target_arch = "x86_64"))]
mod avx2_lanes;
#[cfg(all(feature = "x86-avx2", target_arch = "x86_64"))]
mod avx2_tweakable;
#[cfg(all(feature = "x86-avx2", target_arch = "x86_64"))]
mod avx2_vectors;
mod chains;
#[cfg(test)]
#[path = "../tests/constant_time/mod.rs"]
mod constant_time;
#[cfg(test)]
#[path = "../tests/earlier_forms/mod.rs"]
mod earlier_forms;
mod engine;
mod fxmss_sign;
mod hash_values;
mod indexes;
#[cfg(any(feature = "arm-sha2", feature = "x86-sha-ni"))]
mod instruction_lanes;
mod key_order;
mod keys;
mod message_digest;
pub mod params;
mod refusal;
#[cfg(not(bitcoin2050_shrincs_control_without_wiping))]
mod registers;
mod secret;
#[cfg(all(
    feature = "arm-sha2",
    target_arch = "aarch64",
    target_endian = "little"
))]
mod sha256_arm_lanes;
mod sha256_portable;
mod sha256_portable_lanes;
mod sha256_stream;
#[cfg(all(feature = "x86-sha-ni", target_arch = "x86_64"))]
mod sha256_x86_lanes;
mod sign;
mod signature;
mod signature_writer;
mod signer;
mod slh_dsa_sign;
mod state;
mod stateless_trees;
mod threads;
mod treehash;
mod trees;
mod tweakable;
mod verify;
#[cfg(any(
    all(
        feature = "arm-sha2",
        target_arch = "aarch64",
        target_endian = "little"
    ),
    all(feature = "x86-avx2", target_arch = "x86_64")
))]
mod whole_constructions;
#[cfg(any(feature = "arm-sha2", feature = "x86-sha-ni"))]
mod whole_work;
mod wots;
mod wots_keys;

/// Compiles the examples of the README with the doctests, so that they never go stale.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeExamples;

pub use engine::{Sha256Engine, Sha256EngineName};
pub use keys::{
    FxmssStructure, KeyError, SecretKey, TreeShape, generate_keys, generate_keys_counting,
    generate_keys_with_engine,
};
pub use secret::wipe_bytes as wipe;
pub use sign::{
    SignError, sign_stateful, sign_stateful_with_engine, sign_stateless, sign_stateless_with_engine,
};
pub use signature::SignatureDecodeError;
pub use signature_writer::Signature;
pub use signer::Signer;
pub use state::{STATE_RECORD_SIZE_BYTES, StateError, StateRecord, StateReservation};
pub use trees::FxmssLeaf;
pub use verify::{PublicKey, SignatureKind, Verified, VerifyError, verify, verify_with_engine};
