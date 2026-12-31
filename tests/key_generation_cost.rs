// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Key generation costs what the BIP's "Key Generation" table says, in SHA-256
//! compressions, for every structure of the table.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]
use bitcoin2050_shrincs::{FxmssStructure, Sha256Engine, generate_keys_counting};

/// The `pk_seed` block, absorbed once.
const SEED_ABSORPTION: u64 = 1;

/// The BIP's table: structure (shape, depth) and total compressions.
const BIP_KEY_GENERATION_TABLE: [([u8; 2], u64); 6] = [
    ([0, 31], 309_054),
    ([0, 255], 425_982),
    ([1, 5], 309_054),
    ([1, 8], 425_982),
    ([1, 10], 826_878),
    ([1, 12], 2_430_462),
];

#[test]
fn derived_key_generation_costs_the_bip_table() {
    for (structure_bytes, bip_compressions) in BIP_KEY_GENERATION_TABLE {
        let structure = FxmssStructure::from_bytes(structure_bytes).unwrap();
        let (_secret_key, compressions) =
            generate_keys_counting(Sha256Engine::fastest(), &[7; 48], structure);
        assert_eq!(
            compressions - SEED_ABSORPTION,
            bip_compressions,
            "{structure_bytes:?}"
        );
    }
}
