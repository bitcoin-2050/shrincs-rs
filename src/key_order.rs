// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! A public key as the key of a map or of a set: the customer who has it, the list of those who may come in.

use core::cmp::Ordering;
use core::hash::{Hash, Hasher};

use crate::verify::PublicKey;

impl Hash for PublicKey {
    fn hash<State: Hasher>(&self, state: &mut State) {
        self.to_bytes().hash(state);
    }
}

/// The order of the bytes: it means nothing, and is always the same.
impl Ord for PublicKey {
    fn cmp(&self, other: &PublicKey) -> Ordering {
        self.to_bytes().cmp(&other.to_bytes())
    }
}

impl PartialOrd for PublicKey {
    fn partial_cmp(&self, other: &PublicKey) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
