// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Shared helpers of the integration tests: hex, the vector files, and reservations at a chosen
//! counter.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "shared helpers of the test files: each uses a subset, and a failure is the test failure"
)]

use std::fmt::Write as _;
use std::path::PathBuf;

use bitcoin2050_shrincs::{SecretKey, StateRecord, StateReservation};

/// One line of `tests/data/reference-0e04c857.txt`.
#[derive(Debug, Clone)]
pub(crate) struct ReferenceVector {
    pub(crate) label: String,
    pub(crate) expected_accepted: bool,
    pub(crate) message: Vec<u8>,
    pub(crate) context: Vec<u8>,
    pub(crate) public_key: Vec<u8>,
    pub(crate) signature: Vec<u8>,
}

pub(crate) fn decode_hex(field: &str) -> Vec<u8> {
    if field == "-" {
        return Vec::new();
    }
    assert!(field.len().is_multiple_of(2), "odd hex length");
    let mut bytes = Vec::with_capacity(field.len() / 2);
    for pair in field.as_bytes().chunks(2) {
        let digits = std::str::from_utf8(pair).unwrap();
        bytes.push(u8::from_str_radix(digits, 16).unwrap());
    }
    bytes
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "-".to_owned();
    }
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(text, "{byte:02x}").unwrap();
    }
    text
}

pub(crate) fn vector_path(file_name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("data")
        .join(file_name)
}

/// The reservation of `counter`, taken the only way there is: a new record, reserved until it gets
/// there. The tests sign at the counters of the vectors this way.
pub(crate) fn reservation_at(secret_key: &SecretKey, counter: u64) -> StateReservation {
    let mut record = StateRecord::new(secret_key).unwrap();
    for earlier_counter in 0..counter {
        let earlier_reservation = record.reserve(secret_key).unwrap();
        assert_eq!(earlier_reservation.counter(), earlier_counter);
    }
    record.reserve(secret_key).unwrap()
}

/// Every vector of `tests/data/reference-0e04c857.txt` (made by the BIP 363 reference).
pub(crate) fn reference_vectors() -> Vec<ReferenceVector> {
    let text = std::fs::read_to_string(vector_path("reference-0e04c857.txt")).unwrap();
    let mut vectors = Vec::new();
    for line in text.lines().filter(|line| !line.starts_with('#')) {
        let fields: Vec<&str> = line.split(' ').collect();
        assert_eq!(fields.len(), 6, "{line}");
        vectors.push(ReferenceVector {
            label: fields[0].to_owned(),
            expected_accepted: fields[1] == "1",
            message: decode_hex(fields[2]),
            context: decode_hex(fields[3]),
            public_key: decode_hex(fields[4]),
            signature: decode_hex(fields[5]),
        });
    }
    vectors
}
