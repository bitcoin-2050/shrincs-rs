// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The cost of verification in SHA-256 compressions, against the model BIP 363 gives
//! ("Performance", "Verification"): 255 to 509 compressions stateful and 467 to 2,792
//! stateless, for a 32-byte message and an empty context. Our counts include one more
//! compression, the absorption of `pk_seed`, which the BIP counts as cached.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]
mod support;

use bitcoin2050_shrincs::{Sha256Engine, SignatureKind, verify_with_engine};
use support::reference_vectors;

/// The `pk_seed` block, absorbed once per verification.
const SEED_ABSORPTION: u64 = 1;

/// Blocks of a SHA-256 message of `length_bytes` bytes, padding included.
fn padded_blocks(length_bytes: usize) -> u64 {
    (length_bytes + 9).div_ceil(64) as u64
}

/// The stateful cost by the BIP's definitions: `H_msg_sf` (inner over `R + pk_seed +
/// sf_root + leaf + 0x00 + len(ctx) + ctx + sl_root + M`, outer over 73 bytes),
/// `H_grind` (1), 240 chain steps, `T_sf` (9 blocks after `pk_seed`), one `H` per level.
fn stateful_model(message_len: usize, context_len: usize, leaf_depth: u64) -> u64 {
    let inner = padded_blocks(16 + 16 + 16 + 9 + 2 + context_len + 16 + message_len);
    let outer = padded_blocks(16 + 16 + 32 + 9);
    let chain_steps = 32 * 15 - 240;
    let t_sf = padded_blocks(64 + 22 + 512) - 1;
    inner + outer + 1 + chain_steps + t_sf + leaf_depth
}

/// The stateless cost without the chain steps, which depend on the digest: `H_msg_sl`,
/// FORS (10 leaves and 130 nodes), `T_k`, and per layer `T_sl` and 9 nodes.
fn stateless_model_without_chains(message_len: usize, context_len: usize) -> u64 {
    let inner = padded_blocks(16 + 16 + 16 + 2 + context_len + 16 + message_len);
    let outer = padded_blocks(16 + 16 + 32 + 4);
    let fors = 10 * (1 + 13);
    let t_k = padded_blocks(64 + 22 + 160) - 1;
    let per_layer = (padded_blocks(64 + 22 + 560) - 1) + 9;
    inner + outer + fors + t_k + 5 * per_layer
}

/// The BIP's two stateful bounds, from the model: 255 at depth 1, 509 at depth 255.
#[test]
fn derived_stateful_model_gives_the_bip_bounds() {
    assert_eq!(stateful_model(32, 0, 1), 255);
    assert_eq!(stateful_model(32, 0, 255), 509);
}

/// The BIP's two stateless bounds: 225 chain steps at least (five layers of 45), 2,550
/// at most (five layers of 510), on top of the fixed part.
#[test]
fn derived_stateless_model_gives_the_bip_bounds() {
    assert_eq!(stateless_model_without_chains(32, 0) + 5 * 45, 467);
    assert_eq!(stateless_model_without_chains(32, 0) + 5 * 510, 2792);
}

/// Every reference signature costs exactly the model's count (stateful), or the fixed
/// part plus a chain count within the BIP's range (stateless), on every engine.
#[test]
fn derived_every_verification_costs_what_the_bip_model_says() {
    for vector in reference_vectors() {
        for engine in [Sha256Engine::portable(), Sha256Engine::fastest()] {
            let verified = verify_with_engine(
                engine,
                &vector.message,
                &vector.signature,
                &vector.context,
                &vector.public_key,
            )
            .unwrap();
            let counted = verified.compressions - SEED_ABSORPTION;
            match verified.kind {
                SignatureKind::Stateful { leaf_height } => {
                    let depth = 255 - u64::from(leaf_height);
                    let expected =
                        stateful_model(vector.message.len(), vector.context.len(), depth);
                    assert_eq!(counted, expected, "{}", vector.label);
                }
                SignatureKind::Stateless => {
                    let fixed =
                        stateless_model_without_chains(vector.message.len(), vector.context.len());
                    let chain_steps = counted - fixed;
                    assert!(
                        (5 * 45..=5 * 510).contains(&chain_steps),
                        "{}: {chain_steps}",
                        vector.label
                    );
                }
            }
        }
    }
}

/// The engine changes neither the verdict nor the count.
#[test]
fn neutral_engine_changes_neither_verdict_nor_cost() {
    for vector in reference_vectors() {
        let portable = verify_with_engine(
            Sha256Engine::portable(),
            &vector.message,
            &vector.signature,
            &vector.context,
            &vector.public_key,
        );
        let fastest = verify_with_engine(
            Sha256Engine::fastest(),
            &vector.message,
            &vector.signature,
            &vector.context,
            &vector.public_key,
        );
        assert_eq!(portable, fastest, "{}", vector.label);
    }
}
