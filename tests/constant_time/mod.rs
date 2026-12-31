// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Does the time of the signer follow its secret? The steps that touch one are timed: the digest of a
//! secret message, the chains of a WOTS+C signature, sixty-four FORS leaves, `PRF_msg_sf`, and the leaves of both
//! trees of a key. They are not public, so this file is compiled into the crate, for its tests only.
//!
//! ```sh
//! cargo test --release --lib constant_time -- --ignored --nocapture
//! ```
//!
//! `SHRINCS_TIMING_SEED`, a number, draws other secrets: runs with different seeds are independent.
//!
//! The control is the search of the counter of a WOTS+C signature: the number of its attempts follows the
//! digest.

mod dudect;

use std::hint::black_box;

use crate::address::AddressPrefix;
use crate::engine::{HashEngine, HashValue, Sha256Engine};
use crate::fxmss_sign::grind_counter;
use crate::message_digest::{BoundMessage, Context, LEAF_POSITION_SIZE_BYTES, stateful_randomizer};
use crate::params::{HASH_SIZE_BYTES, WOTS_C_CHAIN_COUNT};
use crate::sha256_stream::sha256_of_parts;
use crate::treehash::{ForsLeaves, subtree_root};
use crate::tweakable::TweakableHash;
use crate::wots_keys::{WotsKey, wots_public_keys, wots_sign_chains};
use dudect::{Expected, LEAK_THRESHOLD_T, MEASUREMENTS, Randomness, Secrets, count_alarms, holds};

const SEED: u64 = 0x2026_1218_0029_0028;
const SEED_VARIABLE: &str = "SHRINCS_TIMING_SEED";
/// One block and a half.
const SECRET_MESSAGE_BYTES: usize = 96;
/// What the comparison of the trial expects.
const EXPECTED_MESSAGE: [u8; SECRET_MESSAGE_BYTES] = [0x5a; SECRET_MESSAGE_BYTES];
/// How many times the trial itself is tried, in each direction.
const PASSES_OF_THE_TRIAL: usize = 50;
const PUBLIC_SEED: [u8; HASH_SIZE_BYTES] = [0x5a; HASH_SIZE_BYTES];
const STRUCTURE: [u8; 2] = [0, 5];
const LEAF: AddressPrefix = AddressPrefix {
    height: 250,
    index: 1,
};
/// 64 leaves.
const FORS_SUBTREE_HEIGHT: u32 = 6;

fn hashes(engine: Sha256Engine) -> TweakableHash {
    TweakableHash::new(HashEngine::new(engine), &PUBLIC_SEED)
}

/// The digits of a digest that a WOTS+C signature could have: 0 to 15, twice.
fn digits() -> [u8; WOTS_C_CHAIN_COUNT] {
    let mut next_digit = (0..16).cycle();
    std::array::from_fn(|_| next_digit.next().unwrap())
}

/// Times one step of the signer on an engine.
fn step_holds<const LENGTH: usize>(
    engine: Sha256Engine,
    step: &str,
    randomness: &mut Randomness,
    operation: impl FnMut(&[u8; LENGTH]),
) -> bool {
    let name = format!("{}: {step}", engine.name());
    let secrets = Secrets::draw(randomness, |bytes| bytes);
    holds(&name, Expected::NoLeak, &secrets, randomness, operation)
}

fn sign_chains(engine: Sha256Engine, secret_seed: &HashValue) {
    let key = WotsKey::FxmssLeaf {
        leaf: LEAF,
        structure: STRUCTURE,
    };
    let mut values = [[0; HASH_SIZE_BYTES]; WOTS_C_CHAIN_COUNT];
    wots_sign_chains(
        &mut hashes(engine),
        secret_seed,
        key,
        &digits(),
        &mut values,
    );
    black_box(values);
}

/// One leaf of a tree of the key: every chain from its secret start to its end.
fn make_leaf_of_a_key(engine: Sha256Engine, secret_seed: &HashValue, key: WotsKey) {
    let mut public_key = [[0; HASH_SIZE_BYTES]];
    wots_public_keys(&mut hashes(engine), secret_seed, &[key], &mut public_key);
    black_box(public_key);
}

fn make_fors_leaves(engine: Sha256Engine, secret_seed: &HashValue) {
    let leaves = ForsLeaves {
        secret_seed,
        tree: AddressPrefix {
            height: 0,
            index: 7,
        },
        keypair_index: 3,
    };
    black_box(subtree_root(
        &mut hashes(engine),
        &leaves,
        FORS_SUBTREE_HEIGHT,
        0,
    ));
}

fn draw_randomizer(engine: Sha256Engine, message_seed: &HashValue) {
    let message = BoundMessage::new(Context::new(b"").unwrap(), &PUBLIC_SEED, b"a fixed message");
    black_box(stateful_randomizer(
        &mut HashEngine::new(engine),
        message_seed,
        &PUBLIC_SEED,
        &[0; LEAF_POSITION_SIZE_BYTES],
        &message,
    ));
}

/// The fault planted in the trial: it says by its time how many bytes are right.
fn is_equal_with_an_early_exit(left: &[u8], right: &[u8]) -> bool {
    for (left_byte, right_byte) in left.iter().zip(right) {
        if black_box(left_byte) != black_box(right_byte) {
            return false;
        }
    }
    true
}

/// Two classes with the same values, many times over: no alarm may come. Then a fault that a hurried programmer
/// could write, a comparison that stops at the first byte that differs: the alarm must come each time.
fn trial_sees_the_secret_alone(engine: Sha256Engine, randomness: &mut Randomness) -> bool {
    let same_values =
        Secrets::draw_identical(randomness, |bytes: [u8; SECRET_MESSAGE_BYTES]| bytes);
    let false_alarms = count_alarms(PASSES_OF_THE_TRIAL, randomness, &same_values, |message| {
        black_box(sha256_of_parts(&mut HashEngine::new(engine), &[message]));
    });
    println!(
        "two classes with the same values | {false_alarms} alarms in {PASSES_OF_THE_TRIAL} passes, 0 expected"
    );
    let messages = Secrets::draw_beside(randomness, EXPECTED_MESSAGE, |bytes| bytes);
    let alarms = count_alarms(PASSES_OF_THE_TRIAL, randomness, &messages, |message| {
        black_box(is_equal_with_an_early_exit(message, &EXPECTED_MESSAGE));
    });
    println!(
        "a comparison that stops early | {alarms} alarms in {PASSES_OF_THE_TRIAL} passes, {PASSES_OF_THE_TRIAL} expected"
    );
    false_alarms == 0 && alarms == PASSES_OF_THE_TRIAL
}

/// Every step, then the control: whether each verdict is the expected one.
fn trial_holds(engine: Sha256Engine, randomness: &mut Randomness) -> bool {
    let digests = Secrets::draw(randomness, |bytes| bytes);
    let verdicts = [
        step_holds(
            engine,
            "digest of a secret message",
            randomness,
            |message: &[u8; SECRET_MESSAGE_BYTES]| {
                black_box(sha256_of_parts(&mut HashEngine::new(engine), &[message]));
            },
        ),
        step_holds(engine, "WOTS+C signature chains", randomness, |seed| {
            sign_chains(engine, seed);
        }),
        step_holds(engine, "64 FORS leaves", randomness, |seed| {
            make_fors_leaves(engine, seed);
        }),
        step_holds(engine, "PRF_msg_sf", randomness, |seed| {
            draw_randomizer(engine, seed);
        }),
        step_holds(
            engine,
            "making a key: a stateful leaf",
            randomness,
            |seed| {
                let key = WotsKey::FxmssLeaf {
                    leaf: LEAF,
                    structure: STRUCTURE,
                };
                make_leaf_of_a_key(engine, seed, key);
            },
        ),
        step_holds(
            engine,
            "making a key: a stateless leaf",
            randomness,
            |seed| {
                let key = WotsKey::HypertreeLeaf {
                    tree: AddressPrefix {
                        height: 0,
                        index: 7,
                    },
                    keypair_index: 3,
                };
                make_leaf_of_a_key(engine, seed, key);
            },
        ),
        holds(
            &format!("{}: control, WOTS+C counter search", engine.name()),
            Expected::Leak,
            &digests,
            randomness,
            |digest| {
                black_box(grind_counter(&mut hashes(engine), digest, LEAF));
            },
        ),
    ];
    verdicts.iter().all(|is_expected| *is_expected)
}

#[test]
#[ignore = "a measurement of some minutes, on a machine that does nothing else"]
fn derived_the_time_of_the_signer_does_not_follow_its_secret() {
    let seed = std::env::var(SEED_VARIABLE).map_or(SEED, |text| text.parse().unwrap());
    let mut randomness = Randomness::new(seed);
    println!(
        "dudect, {MEASUREMENTS} measurements per operation, threshold |t| > {LEAK_THRESHOLD_T}"
    );
    // On the engine whose operations are the shortest: what disturbs a time by little shows most there.
    let is_trial_sound = trial_sees_the_secret_alone(Sha256Engine::fastest(), &mut randomness);
    println!("operation | |t| all | |t| below p90 | verdict");
    let is_portable_fine = trial_holds(Sha256Engine::portable(), &mut randomness);
    let is_fastest_fine = Sha256Engine::fastest() == Sha256Engine::portable()
        || trial_holds(Sha256Engine::fastest(), &mut randomness);
    assert!(is_trial_sound && is_portable_fine && is_fastest_fine);
}
