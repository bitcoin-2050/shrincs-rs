// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The functions of this crate as they were before their loops were rewritten for the
//! machine-checked proofs, kept to compare the two forms: same inputs, same outputs, same number of
//! compressions. Built for the tests only.

#![expect(
    dead_code,
    unreachable_pub,
    reason = "whole modules, as they were: the comparison calls a part of them"
)]

mod address;
mod chains;
mod engine;
mod message_digest;
mod sha256_portable;
mod sha256_portable_lanes;
mod sha256_stream;
mod trees;
mod tweakable;
mod wots;

mod comparison;
mod path_comparison;
