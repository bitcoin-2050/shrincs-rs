// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The search of a painted stack, and of the registers, for pieces of the secrets.

use std::collections::{HashMap, HashSet};

use crate::secrets::{HASH_BYTES, Secret};

/// A SHA-256 word, which a little-endian processor spills reversed.
const WORD_BYTES: usize = 4;

/// The shortest piece of a secret that a search counts.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Piece {
    /// On the stack: there are so many secrets that four public bytes look like one of them.
    EightBytes,
    /// In the registers: one of them may hold a single word. Chance finds some too: see `other_keys.rs`.
    OneWord,
}

impl Piece {
    fn size_bytes(self) -> usize {
        match self {
            Piece::EightBytes => 2 * WORD_BYTES,
            Piece::OneWord => WORD_BYTES,
        }
    }
}

/// The pieces found, by name of the secret, and how deep below the start of the call each lay.
pub(crate) struct Findings {
    pub(crate) pieces_by_secret: HashMap<&'static str, usize>,
    pub(crate) depths_bytes: Vec<usize>,
}

impl Findings {
    pub(crate) fn total_pieces(&self) -> usize {
        self.pieces_by_secret.values().sum()
    }
}

/// Counts the positions of `memory` that hold a `piece` of one of `secrets`, except the secrets
/// `revealed` shows (a signature reveals the chain starts it signs at index 0).
/// `call_start_offset` is where the call started in `memory`.
pub(crate) fn search(
    piece: Piece,
    memory: &[u8],
    call_start_offset: usize,
    secrets: &[Secret],
    revealed: &[u8],
) -> Findings {
    HiddenPieces::of_secrets(piece, secrets, revealed).found_in(memory, call_start_offset)
}

/// What is searched for: every piece of the secrets that nothing reveals.
pub(crate) struct HiddenPieces {
    piece: Piece,
    names: HashMap<Vec<u8>, &'static str>,
}

impl HiddenPieces {
    /// The pieces of `secrets`, except the secrets that `revealed` shows.
    pub(crate) fn of_secrets(piece: Piece, secrets: &[Secret], revealed: &[u8]) -> HiddenPieces {
        HiddenPieces {
            piece,
            names: pieces_of_hidden_secrets(piece, secrets, &values_in(revealed)),
        }
    }

    /// The positions of `memory` that hold one of them.
    pub(crate) fn found_in(&self, memory: &[u8], call_start_offset: usize) -> Findings {
        let mut pieces_by_secret = HashMap::new();
        let mut depths_bytes = Vec::new();
        for (position, window) in memory.windows(self.piece.size_bytes()).enumerate() {
            if let Some(name) = self.names.get(window) {
                *pieces_by_secret.entry(*name).or_insert(0) += 1;
                depths_bytes.push(call_start_offset.saturating_sub(position));
            }
        }
        Findings {
            pieces_by_secret,
            depths_bytes,
        }
    }
}

/// Every piece of the secrets not among `revealed_values`, in memory order and with each
/// word reversed, with the name of its secret.
fn pieces_of_hidden_secrets(
    piece: Piece,
    secrets: &[Secret],
    revealed_values: &HashSet<&[u8]>,
) -> HashMap<Vec<u8>, &'static str> {
    let mut pieces = HashMap::new();
    for secret in secrets {
        if revealed_values.contains(secret.bytes.as_slice()) {
            continue;
        }
        for form in [secret.bytes, reverse_words(&secret.bytes)] {
            for bytes in form.windows(piece.size_bytes()) {
                pieces.insert(bytes.to_vec(), secret.name);
            }
        }
    }
    pieces
}

/// Every 16 bytes in a row of `bytes`.
pub(crate) fn values_in(bytes: &[u8]) -> HashSet<&[u8]> {
    bytes.windows(HASH_BYTES).collect()
}

/// The value with each 32-bit word reversed.
fn reverse_words(value: &[u8; HASH_BYTES]) -> [u8; HASH_BYTES] {
    let mut reversed = *value;
    let (words, _) = reversed.as_chunks_mut::<WORD_BYTES>();
    for word in words {
        word.reverse();
    }
    reversed
}
