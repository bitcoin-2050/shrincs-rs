// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The state record on any bytes: a refused record is left as it was and gives no reservation; an
//! accepted one gives its counter, below the budget, and moves forward by exactly one.

#![no_main]

use bitcoin2050_shrincs::{
    FxmssStructure, STATE_RECORD_SIZE_BYTES, SecretKey, StateRecord, generate_keys,
};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

/// The key of the target: unbalanced, depth 200, 201 stateful signatures.
fn key() -> &'static SecretKey {
    static KEY: OnceLock<SecretKey> = OnceLock::new();
    KEY.get_or_init(|| {
        let structure = FxmssStructure::from_bytes([0, 200]).unwrap_or_else(|_| unreachable!());
        generate_keys(&[0x5c; 48], structure)
    })
}

/// The first record of the key: making one checks the key, too slow for every input.
fn first_record() -> StateRecord {
    static FIRST_RECORD: OnceLock<[u8; STATE_RECORD_SIZE_BYTES]> = OnceLock::new();
    let bytes = FIRST_RECORD.get_or_init(|| {
        let record = StateRecord::new(key()).unwrap_or_else(|_| unreachable!());
        record.to_bytes()
    });
    StateRecord::from_bytes(*bytes)
}

/// Even first byte: a valid record moved forward to a counter of the input, then bytes changed by
/// pairs (position, value). Odd: the bytes of the input as they are.
fn record_of(data: &[u8]) -> StateRecord {
    let mut record = first_record();
    let Some((&mode, rest)) = data.split_first() else {
        return record;
    };
    if mode & 1 == 1 {
        let mut bytes = [0; STATE_RECORD_SIZE_BYTES];
        for (slot, byte) in bytes.iter_mut().zip(rest) {
            *slot = *byte;
        }
        return StateRecord::from_bytes(bytes);
    }
    let counter = rest.first().copied().unwrap_or(0);
    for _ in 0..counter {
        if record.reserve(key()).is_err() {
            break;
        }
    }
    let mut bytes = record.to_bytes();
    let (changes, _) = rest.get(1..).unwrap_or_default().as_chunks::<2>();
    for [position, value] in changes {
        if let Some(byte) = bytes.get_mut(usize::from(*position) % STATE_RECORD_SIZE_BYTES) {
            *byte ^= value;
        }
    }
    StateRecord::from_bytes(bytes)
}

fuzz_target!(|data: &[u8]| {
    let mut record = record_of(data);
    let before = record.to_bytes();
    let counter_before = record.next_counter(key());
    match record.reserve(key()) {
        Err(_) => assert_eq!(record.to_bytes(), before, "a refused record changed"),
        Ok(reservation) => {
            assert_eq!(Ok(reservation.counter()), counter_before);
            assert!(reservation.counter() < key().structure().signature_budget());
            assert_eq!(record.next_counter(key()), Ok(reservation.counter() + 1));
        }
    }
});
