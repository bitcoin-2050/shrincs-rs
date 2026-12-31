// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Benchmarks (divan): verification of each shape of signature, on the ARM engine and on the
//! portable one, the time to make a key, and the time to sign, each against the `shrincs` 0.2.0 crate,
//! which gives the same bytes. It has the instructions of the processor too: `sha2` takes them by itself on
//! x86-64, and with its feature `asm` on 64-bit ARM.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "a benchmark harness: a failure stops the run, with its location"
)]

use std::hint::black_box;
use std::sync::OnceLock;

use bitcoin2050_shrincs::{
    FxmssStructure, SecretKey, Sha256Engine, StateRecord, StateReservation, generate_keys,
    generate_keys_with_engine, sign_stateful, sign_stateless, sign_stateless_with_engine,
    verify_with_engine,
};
use divan::Bencher;

fn main() {
    divan::main();
}

/// The reservation of `counter`, from a new record reserved until it gets there.
fn reservation_at(key: &SecretKey, counter: u64) -> StateReservation {
    let mut record = StateRecord::new(key).unwrap();
    loop {
        let reservation = record.reserve(key).unwrap();
        if reservation.counter() == counter {
            return reservation;
        }
    }
}

/// One signature of each shape, made once: a 255-deep unbalanced key signs at depths 1,
/// 8, 32 and 255, and statelessly.
struct Fixtures {
    public_key: [u8; 48],
    message: [u8; 32],
    stateful: Vec<(u8, Vec<u8>)>,
    stateless: Vec<u8>,
}

fn fixtures() -> &'static Fixtures {
    static FIXTURES: OnceLock<Fixtures> = OnceLock::new();
    FIXTURES.get_or_init(|| {
        let key: SecretKey =
            generate_keys(&[0x11; 48], FxmssStructure::from_bytes([0, 255]).unwrap());
        let public_key = key.public_key().to_bytes();
        let message = [0x5A; 32];
        let stateful = [1_u8, 8, 32, 255]
            .into_iter()
            .map(|depth| {
                let reservation = reservation_at(&key, u64::from(depth) - 1);
                let signature = sign_stateful(&message, b"", &key, reservation).unwrap();
                (depth, signature.as_bytes().to_vec())
            })
            .collect();
        let stateless = sign_stateless(&message, b"", &key, None)
            .unwrap()
            .as_bytes()
            .to_vec();
        Fixtures {
            public_key,
            message,
            stateful,
            stateless,
        }
    })
}

fn signature_of(shape: &str) -> &'static [u8] {
    let fixtures = fixtures();
    if shape == "stateless" {
        return &fixtures.stateless;
    }
    let depth: u8 = shape.trim_start_matches("stateful-depth-").parse().unwrap();
    &fixtures
        .stateful
        .iter()
        .find(|(fixture_depth, _)| *fixture_depth == depth)
        .unwrap()
        .1
}

const SHAPES: [&str; 5] = [
    "stateful-depth-1",
    "stateful-depth-8",
    "stateful-depth-32",
    "stateful-depth-255",
    "stateless",
];

mod verify {
    use super::{
        Bencher, SHAPES, Sha256Engine, black_box, fixtures, signature_of, verify_with_engine,
    };

    #[divan::bench(args = SHAPES)]
    fn ours_fastest_engine(bencher: Bencher, shape: &str) {
        let fixtures = fixtures();
        let signature = signature_of(shape);
        let engine = Sha256Engine::fastest();
        bencher.bench(|| {
            verify_with_engine(
                engine,
                &fixtures.message,
                black_box(signature),
                b"",
                &fixtures.public_key,
            )
        });
    }

    #[divan::bench(args = SHAPES)]
    fn ours_portable_engine(bencher: Bencher, shape: &str) {
        let fixtures = fixtures();
        let signature = signature_of(shape);
        let engine = Sha256Engine::portable();
        bencher.bench(|| {
            verify_with_engine(
                engine,
                &fixtures.message,
                black_box(signature),
                b"",
                &fixtures.public_key,
            )
        });
    }

    /// The crate verifies the same bytes up to depth 32 and on the stateless path; at
    /// depth 255 it does not accept them (wider leaf index), so it is left out there.
    #[divan::bench(args = ["stateful-depth-1", "stateful-depth-8", "stateful-depth-32", "stateless"])]
    fn shrincs_crate_0_2_0(bencher: Bencher, shape: &str) {
        let fixtures = fixtures();
        let signature = signature_of(shape);
        assert!(shrincs::verify(
            &fixtures.message,
            signature,
            b"",
            &fixtures.public_key
        ));
        bencher.bench(|| {
            shrincs::verify(
                &fixtures.message,
                black_box(signature),
                b"",
                &fixtures.public_key,
            )
        });
    }
}

const SEED: [u8; 48] = [0x22; 48];
/// The structure of our keys, as the other crate writes it.
const THEIR_STRUCTURE: shrincs::TreeStructure = shrincs::TreeStructure::Unbalanced { depth: 255 };

mod make_a_key {
    use super::{
        Bencher, FxmssStructure, SEED, Sha256Engine, THEIR_STRUCTURE, black_box,
        generate_keys_with_engine,
    };

    fn unbalanced_depth_255(bencher: Bencher, engine: Sha256Engine) {
        let structure = FxmssStructure::from_bytes([0, 255]).unwrap();
        bencher.bench(|| generate_keys_with_engine(engine, black_box(&SEED), structure));
    }

    #[divan::bench(sample_count = 10)]
    fn fastest_engine(bencher: Bencher) {
        unbalanced_depth_255(bencher, Sha256Engine::fastest());
    }

    #[divan::bench(sample_count = 10)]
    fn portable_engine(bencher: Bencher) {
        unbalanced_depth_255(bencher, Sha256Engine::portable());
    }

    #[divan::bench(sample_count = 10)]
    fn shrincs_crate_0_2_0(bencher: Bencher) {
        bencher.bench(|| shrincs::keygen(black_box(&SEED), THEIR_STRUCTURE).unwrap());
    }
}

mod sign {
    use super::{
        Bencher, FxmssStructure, SEED, SecretKey, Sha256Engine, StateRecord, THEIR_STRUCTURE,
        black_box, generate_keys, sign_stateful, sign_stateless_with_engine,
    };

    fn key() -> SecretKey {
        generate_keys(&SEED, FxmssStructure::from_bytes([0, 255]).unwrap())
    }

    /// One reservation per signature, as a signer makes them; storing the record is not measured.
    #[divan::bench(sample_count = 10)]
    fn stateful_first_leaf(bencher: Bencher) {
        let key = key();
        let first_record = StateRecord::new(&key).unwrap().to_bytes();
        bencher
            .with_inputs(|| StateRecord::from_bytes(first_record).reserve(&key).unwrap())
            .bench_values(|reservation| {
                sign_stateful(black_box(b"message"), b"", &key, reservation)
            });
    }

    #[divan::bench(sample_count = 10)]
    fn stateless_fastest_engine(bencher: Bencher) {
        let key = key();
        let engine = Sha256Engine::fastest();
        bencher
            .bench(|| sign_stateless_with_engine(engine, black_box(b"message"), b"", &key, None));
    }

    #[divan::bench(sample_count = 10)]
    fn stateless_portable_engine(bencher: Bencher) {
        let key = key();
        let engine = Sha256Engine::portable();
        bencher
            .bench(|| sign_stateless_with_engine(engine, black_box(b"message"), b"", &key, None));
    }

    /// The first leaf, as in `stateful_first_leaf`.
    #[divan::bench(sample_count = 10)]
    fn stateful_shrincs_crate_0_2_0(bencher: Bencher) {
        let key = shrincs::keygen(&SEED, THEIR_STRUCTURE).unwrap();
        bencher.bench(|| {
            shrincs::sign(black_box(b"message"), b"", &key.secret, Some(0), None).unwrap()
        });
    }

    /// It computes the signature once; ours computes it twice and compares.
    #[divan::bench(sample_count = 10)]
    fn stateless_shrincs_crate_0_2_0(bencher: Bencher) {
        let key = shrincs::keygen(&SEED, THEIR_STRUCTURE).unwrap();
        bencher
            .bench(|| shrincs::sign(black_box(b"message"), b"", &key.secret, None, None).unwrap());
    }
}
