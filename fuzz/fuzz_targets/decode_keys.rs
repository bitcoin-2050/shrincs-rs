// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The key decoders on any bytes: they never panic; a secret key that decodes writes
//! back to the same 82 bytes, and its public key to the 48 bytes it carries.

#![no_main]

use bitcoin2050_shrincs::{FxmssStructure, PublicKey, SecretKey};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(secret_key) = SecretKey::from_bytes(data) {
        assert_eq!(secret_key.to_bytes().as_slice(), data);
        let public_key = secret_key.public_key().to_bytes();
        let carried = data
            .get(32..64)
            .unwrap_or_default()
            .iter()
            .chain(data.get(66..82).unwrap_or_default());
        assert!(public_key.iter().eq(carried));
    }
    if let Ok(public_key) = PublicKey::from_bytes(data) {
        assert_eq!(public_key.to_bytes().as_slice(), data);
    }
    if let Some(structure_bytes) = data.first_chunk::<2>()
        && let Ok(structure) = FxmssStructure::from_bytes(*structure_bytes)
    {
        assert_eq!(structure.to_bytes(), *structure_bytes);
    }
});
