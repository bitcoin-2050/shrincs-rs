// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! What bitcoin2050-shrincs leaves of a secret on the stack after a call returns.
//!
//! Each call runs on a thread whose stack is memory of this test, painted beforehand. Once the
//! thread has ended, that memory is searched for the seeds of the key, for the HMAC keys and states
//! made from them, and for the starts of the WOTS+C chains the signature does not reveal: any 8
//! bytes in a row of one of them, in memory order or with each 32-bit word reversed, as a
//! little-endian processor spills the words of SHA-256.
//!
//! The same tests built with `RUSTFLAGS="--cfg bitcoin2050_shrincs_control_without_wiping"` run on
//! a library that wipes nothing. There the search must find the secrets, and the computation must
//! fit in the area the library scrubs: otherwise the test proves nothing.
//!
//! Run it at every optimisation level, since it is the optimiser that removes writes nobody
//! reads: `CARGO_PROFILE_DEV_OPT_LEVEL=<0|1|2|3|s|z> cargo test`.
//!
//! This package is never published. It holds `unsafe` code, to give a thread its stack; the
//! crate it tests forbids `unsafe` code in its default build.

#![cfg(test)]

mod given_back;
mod other_keys;
mod painted_stack;
mod registers;
mod search;
mod secrets;
mod subject;
mod tests;
#[path = "../../tests/support/this_program.rs"]
mod this_program;
#[cfg(feature = "parallel")]
mod worker_stacks;
