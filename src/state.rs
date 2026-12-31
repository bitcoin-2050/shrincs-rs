// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The state record of the stateful path, and the rule that protects it: store, then sign
//! (BIP 363, "On Managing State"; `docs/state.md`, "Store-then-Sign").
//!
//! A [`StateReservation`] is the only way into stateful signing (`sign.rs`), and only
//! [`StateRecord::reserve`] makes one, after it has moved the record's counter forward. The caller
//! stores the record durably before signing: a crash after the store and before the signature loses
//! one leaf, never reuses one.
//!
//! The record is 96 bytes: the magic `SHRSTAT1`, the public key, the next counter big-endian, and the
//! SHA-256 of the three as a checksum. The BIP defines no record: this format is this crate's own,
//! and the C library of the same name writes the same bytes. The checksum has no key: it shows
//! damage, not forgery.

use std::fmt;

use crate::engine::{HashEngine, Sha256Engine};
use crate::keys::{KeyError, SecretKey};
use crate::params::{PUBLIC_KEY_SIZE_BYTES, SHA256_DIGEST_SIZE_BYTES};
use crate::sha256_stream::sha256_of_parts;

/// The record's first bytes: its format and version.
const RECORD_MAGIC: [u8; 8] = *b"SHRSTAT1";
/// Bytes of the counter in the record.
const COUNTER_SIZE_BYTES: usize = 8;
/// Bytes of a state record: magic, public key, next counter, checksum.
pub const STATE_RECORD_SIZE_BYTES: usize =
    RECORD_MAGIC.len() + PUBLIC_KEY_SIZE_BYTES + COUNTER_SIZE_BYTES + SHA256_DIGEST_SIZE_BYTES;

/// The right to make one stateful signature, for one key. It is neither `Clone` nor `Copy`, and
/// signing takes it by value.
#[derive(Debug, PartialEq, Eq)]
pub struct StateReservation {
    pub(crate) counter: u64,
    pub(crate) public_key: [u8; PUBLIC_KEY_SIZE_BYTES],
}

impl StateReservation {
    /// The reserved counter.
    #[must_use]
    pub fn counter(&self) -> u64 {
        self.counter
    }

    /// The key the counter belongs to.
    #[must_use]
    pub fn public_key(&self) -> &[u8; PUBLIC_KEY_SIZE_BYTES] {
        &self.public_key
    }
}

/// Why a record gives no counter. The record is left as it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateError {
    /// The magic or the checksum is wrong. Sign without state.
    Corrupt,
    /// The record belongs to another key.
    AnotherKey,
    /// Every stateful signature of the key is used: sign without state.
    Exhausted {
        /// The key's number of stateful signatures.
        budget: u64,
    },
}

impl fmt::Display for StateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StateError::Corrupt => {
                formatter.write_str("SHRINCS state record refused: it is damaged")
            }
            StateError::AnotherKey => {
                formatter.write_str("SHRINCS state record refused: it belongs to another key")
            }
            StateError::Exhausted { budget } => write!(
                formatter,
                "SHRINCS state record refused: all {budget} stateful signatures of the key are used"
            ),
        }
    }
}

impl std::error::Error for StateError {}

/// The state record of a key: 96 bytes to keep where a crash does not lose them. It is not
/// `Clone`: a second copy of a record is how a leaf gets used twice.
///
/// It shows damage, not forgery: whoever can write your file can write an older counter with a right
/// checksum. Protect it like the key.
#[derive(PartialEq, Eq)]
pub struct StateRecord {
    bytes: [u8; STATE_RECORD_SIZE_BYTES],
}

impl fmt::Debug for StateRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StateRecord")
            .field("bytes", &self.bytes)
            .finish()
    }
}

impl StateRecord {
    /// The record of a key that has never signed, with the fastest engine. Create it once, with the
    /// key, and store it before the first signature: a second record for the same key would use its
    /// leaves again.
    ///
    /// It checks the key first, as [`SecretKey::is_consistent`] does and at the same cost: a key with a
    /// changed root would get a new record, and sign again with the leaves the true key has used. A key
    /// that comes from elsewhere goes through [`SecretKey::is_consistent_with`] before.
    ///
    /// # Errors
    ///
    /// [`KeyError::Inconsistent`] when the key is not the one its seed and structure give.
    pub fn new(secret_key: &SecretKey) -> Result<StateRecord, KeyError> {
        StateRecord::new_with_engine(Sha256Engine::fastest(), secret_key)
    }

    /// [`StateRecord::new`] with a chosen engine.
    ///
    /// # Errors
    ///
    /// [`KeyError::Inconsistent`] when the key is not the one its seed and structure give.
    pub fn new_with_engine(
        engine: Sha256Engine,
        secret_key: &SecretKey,
    ) -> Result<StateRecord, KeyError> {
        if !secret_key.is_consistent(engine) {
            return Err(KeyError::Inconsistent);
        }
        Ok(StateRecord::of_checked_key(secret_key))
    }

    /// [`StateRecord::new`] for a key that was just checked.
    pub(crate) fn of_checked_key(secret_key: &SecretKey) -> StateRecord {
        StateRecord {
            bytes: encode_record(&secret_key.public_key().to_bytes(), 0),
        }
    }

    /// A record read back from storage. Its bytes are checked when it is used.
    #[must_use]
    pub fn from_bytes(bytes: [u8; STATE_RECORD_SIZE_BYTES]) -> StateRecord {
        StateRecord { bytes }
    }

    /// The bytes to store.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; STATE_RECORD_SIZE_BYTES] {
        self.bytes
    }

    /// The counter the next reservation will get. Once every short signature is made, it is their number, and
    /// the reservation is refused ([`StateError::Exhausted`]).
    ///
    /// # Errors
    ///
    /// [`StateError::Corrupt`] or [`StateError::AnotherKey`].
    pub fn next_counter(&self, secret_key: &SecretKey) -> Result<u64, StateError> {
        let fields = RecordFields::decode(&self.bytes).ok_or(StateError::Corrupt)?;
        if fields.public_key != secret_key.public_key().to_bytes() {
            return Err(StateError::AnotherKey);
        }
        Ok(fields.next_counter)
    }

    /// Checks the record, moves its counter forward and gives the reservation of the old one.
    /// Store the record before you sign with it.
    ///
    /// # Errors
    ///
    /// [`StateError::Corrupt`], [`StateError::AnotherKey`] or [`StateError::Exhausted`]; the record
    /// is then left as it was.
    pub fn reserve(&mut self, secret_key: &SecretKey) -> Result<StateReservation, StateError> {
        let counter = self.next_counter(secret_key)?;
        let budget = secret_key.structure().signature_budget();
        if counter >= budget {
            return Err(StateError::Exhausted { budget });
        }
        let public_key = secret_key.public_key().to_bytes();
        self.bytes = encode_record(&public_key, counter + 1);
        Ok(StateReservation {
            counter,
            public_key,
        })
    }
}

/// The fields of a record that passed its checks.
struct RecordFields {
    public_key: [u8; PUBLIC_KEY_SIZE_BYTES],
    next_counter: u64,
}

impl RecordFields {
    fn decode(record: &[u8; STATE_RECORD_SIZE_BYTES]) -> Option<RecordFields> {
        let (_magic, rest) = record.split_first_chunk::<8>()?;
        let (public_key, rest) = rest.split_first_chunk::<PUBLIC_KEY_SIZE_BYTES>()?;
        let (counter_bytes, _checksum) = rest.split_first_chunk::<COUNTER_SIZE_BYTES>()?;
        let next_counter = u64::from_be_bytes(*counter_bytes);
        // Re-encoding writes the magic and recomputes the checksum: one comparison checks every field.
        if encode_record(public_key, next_counter) != *record {
            return None;
        }
        Some(RecordFields {
            public_key: *public_key,
            next_counter,
        })
    }
}

/// Magic, public key, next counter, and the SHA-256 of the three as a checksum. The checksum runs
/// on the portable engine, so that reading a record asks nothing of the processor.
fn encode_record(
    public_key: &[u8; PUBLIC_KEY_SIZE_BYTES],
    next_counter: u64,
) -> [u8; STATE_RECORD_SIZE_BYTES] {
    let counter_bytes = next_counter.to_be_bytes();
    let mut hashing = HashEngine::new(Sha256Engine::portable());
    let checksum = sha256_of_parts(&mut hashing, &[&RECORD_MAGIC, public_key, &counter_bytes]);
    let mut record = [0; STATE_RECORD_SIZE_BYTES];
    let fields = RECORD_MAGIC
        .iter()
        .chain(public_key)
        .chain(&counter_bytes)
        .chain(&checksum);
    for (slot, byte) in record.iter_mut().zip(fields) {
        *slot = *byte;
    }
    record
}
