// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! What the calls work on. It lives on the heap, outside the painted stack.

use bitcoin2050_shrincs::{
    FxmssStructure, SecretKey, Sha256Engine, Signer, StateRecord, StateReservation, TreeShape,
    generate_keys_with_engine,
};

use crate::other_keys::key_of_this_process;

/// The trees of the keys, which take little time to make. The second one goes the other way, that of the balanced trees: a
/// deeper one takes no more stack.
pub(crate) const SMALL_TREE: (TreeShape, u8) = (TreeShape::Unbalanced, 3);
pub(crate) const BALANCED_TREE: (TreeShape, u8) = (TreeShape::Balanced, 5);
/// Where the stateless root starts in the 82 bytes of a secret key.
const STATELESS_ROOT_OFFSET: usize = 48;
/// The message signed.
pub(crate) const MESSAGE: &[u8] = b"a message";

/// A key, its record and a reservation, made before the call; and what the call returns.
pub(crate) struct Subject {
    pub(crate) engine: Sha256Engine,
    pub(crate) seed: [u8; 48],
    pub(crate) structure: FxmssStructure,
    pub(crate) secret_key: SecretKey,
    /// The same seeds with another stateless root: signing without a state is refused at its very end.
    pub(crate) changed_key: SecretKey,
    /// The same key, that a call may take to make a signer.
    pub(crate) key_to_keep: Option<SecretKey>,
    pub(crate) signer: Option<Signer>,
    pub(crate) secret_key_bytes: [u8; 82],
    pub(crate) record: StateRecord,
    pub(crate) reservation: Option<StateReservation>,
    pub(crate) signature: Vec<u8>,
    pub(crate) public_key: [u8; 48],
    pub(crate) is_consistent: bool,
}

/// The seed of a key. Its bytes repeat nowhere, and are not at the same places in the seed of another key.
pub(crate) fn seed_of_key(key: u8) -> [u8; 48] {
    let mut seed = [0; 48];
    let first_byte = 0x31_u8.wrapping_add(key.wrapping_mul(0x1d));
    for (position, byte) in (0_u8..).zip(seed.iter_mut()) {
        *byte = first_byte.wrapping_add(position.wrapping_mul(0x4d));
    }
    seed
}

impl Subject {
    /// A subject on `engine`, with the key of this process.
    pub(crate) fn prepare(engine: Sha256Engine) -> Box<Subject> {
        Subject::prepare_tree(engine, SMALL_TREE)
    }

    /// The same with this tree.
    pub(crate) fn prepare_tree(
        engine: Sha256Engine,
        (shape, depth): (TreeShape, u8),
    ) -> Box<Subject> {
        let seed = seed_of_key(key_of_this_process());
        let structure = FxmssStructure::new(shape, depth).expect("these trees exist");
        let secret_key = generate_keys_with_engine(engine, &seed, structure);
        let mut record = StateRecord::new_with_engine(engine, &secret_key)
            .expect("the key was just made from its seed");
        let reservation = record
            .reserve(&secret_key)
            .expect("a new record reserves counter 0");
        let same_key = || generate_keys_with_engine(engine, &seed, structure);
        let signer =
            Signer::with_engine(engine, same_key()).expect("the key was just made from its seed");
        let mut changed_bytes = secret_key.to_bytes();
        changed_bytes[STATELESS_ROOT_OFFSET] ^= 1;
        let changed_key = SecretKey::from_bytes(&changed_bytes).expect("its structure is right");
        Box::new(Subject {
            engine,
            seed,
            structure,
            secret_key_bytes: secret_key.to_bytes(),
            secret_key,
            changed_key,
            key_to_keep: Some(same_key()),
            signer: Some(signer),
            record,
            reservation: Some(reservation),
            signature: Vec::new(),
            public_key: [0; 48],
            is_consistent: false,
        })
    }
}
