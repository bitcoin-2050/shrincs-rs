// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! One signature with the key and the state of a folder, which are made the first time.

use std::path::Path;

use bitcoin2050_shrincs::{
    FxmssStructure, SecretKey, Signature, TreeShape, generate_keys,
    params::{PUBLIC_KEY_SIZE_BYTES, SECRET_KEY_SIZE_BYTES, SEED_SIZE_BYTES},
    sign_stateful, verify, wipe,
};

use crate::store::{FileStateStore, entry_at, store_new_secret};

/// The depth of the key's tree: 256 signatures, the first ones the shortest.
const TREE_DEPTH: u8 = 255;

/// A signature, the leaf that made it, and the key that checks it.
#[derive(Debug)]
pub(crate) struct SignedMessage {
    pub(crate) leaf_number: u64,
    pub(crate) public_key: [u8; PUBLIC_KEY_SIZE_BYTES],
    pub(crate) signature: Signature,
}

/// Signs with the next leaf of the key of this folder. A key without its state never signs, and gets no other state:
/// nobody knows which of its leaves are used.
///
/// # Errors
///
/// What could not be read, stored or signed. The leaf may then be lost, and never signs twice.
pub(crate) fn sign_one(
    folder: &Path,
    message: &[u8],
) -> Result<SignedMessage, Box<dyn std::error::Error>> {
    let key_path = folder.join("secret_key");
    let record_path = folder.join("state");
    let (secret_key, mut store) = if entry_at(&key_path)?.is_some() {
        let mut key_bytes = std::fs::read(&key_path)
            .map_err(|error| format!("cannot read {}: {error}", key_path.display()))?;
        let read_key = SecretKey::from_bytes(&key_bytes);
        wipe(&mut key_bytes);
        let secret_key = read_key?;
        let store = FileStateStore::open(&record_path, &secret_key)?;
        (secret_key, store)
    } else {
        create_signer(&key_path, &record_path)?
    };
    let reservation = store.reserve(&secret_key)?;
    let leaf_number = reservation.counter();
    let signature = sign_stateful(message, b"", &secret_key, reservation)?;
    let public_key = secret_key.public_key().to_bytes();
    verify(message, signature.as_bytes(), b"", &public_key)?;
    Ok(SignedMessage {
        leaf_number,
        public_key,
        signature,
    })
}

/// Makes a key and its record. The record is stored first: a key without a record would be a key
/// whose used leaves nobody knows.
fn create_signer(
    key_path: &Path,
    record_path: &Path,
) -> Result<(SecretKey, FileStateStore), Box<dyn std::error::Error>> {
    let mut seed = [0; SEED_SIZE_BYTES];
    getrandom::fill(&mut seed)?;
    let secret_key = generate_keys(
        &seed,
        FxmssStructure::new(TreeShape::Unbalanced, TREE_DEPTH)?,
    );
    wipe(&mut seed);
    let store = FileStateStore::create(record_path, &secret_key)?;
    let mut key_bytes = [0; SECRET_KEY_SIZE_BYTES];
    secret_key.write_to(&mut key_bytes);
    let stored = store_new_secret(key_path, &key_bytes);
    wipe(&mut key_bytes);
    stored?;
    Ok((secret_key, store))
}
