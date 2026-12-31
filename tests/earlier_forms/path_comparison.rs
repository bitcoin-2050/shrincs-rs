// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The digests, the chains, the one-time signatures and the trees in their two forms, side by side, on inputs
//! drawn from a fixed seed: same outputs, same number of compressions.

use super::comparison::{SeededInputs, earlier_engine_of};
use super::{
    address as earlier_address, chains as earlier_chains, message_digest as earlier_digest,
    trees as earlier_trees, tweakable as earlier_tweakable, wots as earlier_wots,
};
use crate::address::{Address, AddressPrefix};
use crate::chains::{ChainWalk, MAX_WALKED_CHAINS, ONE_KEY_CHAINS, Secrecy, walk_chains};
use crate::engine::{HashEngine, HashValue, Sha256Engine};
use crate::message_digest::{
    BoundMessage, Context, DigestKey, encode_leaf_position, split_stateless_digest,
    stateful_message_digest, stateful_randomizer, stateless_message_digest, stateless_randomizer,
};
use crate::sha256_stream::tests::every_engine;
use crate::trees::{
    ForsSignature, FxmssLeaf, fors_public_key_from_signature, fxmss_root_from_leaf,
    xmss_root_from_leaf,
};
use crate::tweakable::TweakableHash;
use crate::wots::{
    WotsCSignature, WotsTwKeyPair, wots_c_public_key_from_signature,
    wots_tw_public_key_from_signature,
};

/// How many inputs each comparison draws: a whole path is long.
const DRAWN_PATHS: usize = 200;
/// Counters tried for each digest: about one in seventy gives the constant sum.
const DRAWN_COUNTERS: usize = 100;
const MAX_MESSAGE_LEN_BYTES: usize = 300;
/// The last index of a chain, in both schemes.
const LAST_INDEX: usize = 15;

/// The hashes under one key, in the two forms.
struct BothHashes {
    now: TweakableHash,
    earlier: earlier_tweakable::TweakableHash,
}

impl BothHashes {
    fn new(engine: Sha256Engine, inputs: &mut SeededInputs) -> BothHashes {
        let pk_seed: HashValue = inputs.array();
        BothHashes {
            now: TweakableHash::new(HashEngine::new(engine), &pk_seed),
            earlier: earlier_tweakable::TweakableHash::new(earlier_engine_of(engine), &pk_seed),
        }
    }

    fn assert_same_cost(&self) {
        assert_eq!(self.now.compressions(), self.earlier.compressions());
    }
}

/// The same tree or leaf, written by the two forms.
fn drawn_prefix(inputs: &mut SeededInputs) -> (AddressPrefix, earlier_address::AddressPrefix) {
    let height = inputs.array::<1>()[0];
    let index = inputs.next_number();
    (
        AddressPrefix { height, index },
        earlier_address::AddressPrefix { height, index },
    )
}

fn drawn_values(inputs: &mut SeededInputs, count: usize) -> Vec<HashValue> {
    std::iter::repeat_with(|| inputs.array())
        .take(count)
        .collect()
}

/// What a digest or a randomizer is computed from.
struct DigestInputs {
    context: Vec<u8>,
    message: Vec<u8>,
    randomizer: HashValue,
    public_seed: HashValue,
    root: HashValue,
    bound_root: HashValue,
    leaf_height: u8,
    leaf_index: u32,
}

impl DigestInputs {
    fn drawn(inputs: &mut SeededInputs) -> DigestInputs {
        let context_length = inputs.below(256);
        let message_length = inputs.below(MAX_MESSAGE_LEN_BYTES);
        DigestInputs {
            context: inputs.bytes(context_length),
            message: inputs.bytes(message_length),
            randomizer: inputs.array(),
            public_seed: inputs.array(),
            root: inputs.array(),
            bound_root: inputs.array(),
            leaf_height: inputs.array::<1>()[0],
            leaf_index: u32::from_be_bytes(inputs.array()),
        }
    }

    fn bound(&self) -> BoundMessage<'_> {
        let context = Context::new(&self.context).unwrap();
        BoundMessage::new(context, &self.bound_root, &self.message)
    }

    fn earlier_bound(&self) -> earlier_digest::BoundMessage<'_> {
        let context = earlier_digest::Context::new(&self.context).unwrap();
        earlier_digest::BoundMessage::new(context, &self.bound_root, &self.message)
    }

    fn key(&self) -> DigestKey<'_> {
        DigestKey {
            randomizer: &self.randomizer,
            public_seed: &self.public_seed,
            root: &self.root,
        }
    }

    fn earlier_key(&self) -> earlier_digest::DigestKey<'_> {
        earlier_digest::DigestKey {
            randomizer: &self.randomizer,
            public_seed: &self.public_seed,
            root: &self.root,
        }
    }
}

#[test]
fn neutral_message_digests_are_those_of_the_earlier_form() {
    let mut inputs = SeededInputs::new(7);
    for engine in every_engine() {
        for _ in 0..DRAWN_PATHS {
            let mut hashing = HashEngine::new(engine);
            let mut earlier_hashing = earlier_engine_of(engine);
            let drawn = DigestInputs::drawn(&mut inputs);
            let position = encode_leaf_position(drawn.leaf_height, drawn.leaf_index);
            assert_eq!(
                position,
                earlier_digest::encode_leaf_position(drawn.leaf_height, drawn.leaf_index)
            );
            assert_eq!(
                stateful_message_digest(&mut hashing, &drawn.key(), &position, &drawn.bound()),
                earlier_digest::stateful_message_digest(
                    &mut earlier_hashing,
                    &drawn.earlier_key(),
                    &position,
                    &drawn.earlier_bound()
                )
            );
            let digest = stateless_message_digest(&mut hashing, &drawn.key(), &drawn.bound());
            assert_eq!(
                digest,
                earlier_digest::stateless_message_digest(
                    &mut earlier_hashing,
                    &drawn.earlier_key(),
                    &drawn.earlier_bound()
                )
            );
            let fields = split_stateless_digest(&digest);
            let earlier_fields = earlier_digest::split_stateless_digest(&digest);
            assert_eq!(fields.fors_digest, earlier_fields.fors_digest);
            assert_eq!(fields.tree_index, earlier_fields.tree_index);
            assert_eq!(fields.leaf_index, earlier_fields.leaf_index);
            assert_eq!(hashing.compressions(), earlier_hashing.compressions());
        }
    }
}

#[test]
fn neutral_randomizers_are_those_of_the_earlier_form() {
    let mut inputs = SeededInputs::new(11);
    for engine in every_engine() {
        for _ in 0..DRAWN_PATHS {
            let mut hashing = HashEngine::new(engine);
            let mut earlier_hashing = earlier_engine_of(engine);
            let drawn = DigestInputs::drawn(&mut inputs);
            let position = encode_leaf_position(drawn.leaf_height, drawn.leaf_index);
            assert_eq!(
                stateful_randomizer(
                    &mut hashing,
                    &drawn.root,
                    &drawn.public_seed,
                    &position,
                    &drawn.bound()
                ),
                earlier_digest::stateful_randomizer(
                    &mut earlier_hashing,
                    &drawn.root,
                    &drawn.public_seed,
                    &position,
                    &drawn.earlier_bound()
                )
            );
            assert_eq!(
                stateless_randomizer(&mut hashing, &drawn.root, &drawn.randomizer, &drawn.bound()),
                earlier_digest::stateless_randomizer(
                    &mut earlier_hashing,
                    &drawn.root,
                    &drawn.randomizer,
                    &drawn.earlier_bound()
                )
            );
            assert_eq!(hashing.compressions(), earlier_hashing.compressions());
        }
    }
}

#[test]
fn neutral_walks_are_those_of_the_earlier_form() {
    let mut inputs = SeededInputs::new(8);
    for engine in every_engine() {
        for drawn in 0..DRAWN_PATHS {
            let mut hashes = BothHashes::new(engine, &mut inputs);
            let chains_per_key = [32, 35][inputs.below(2)];
            let key_count = 1 + inputs.below(4);
            let chain_count = 1 + inputs.below(key_count * chains_per_key);
            let mut key_addresses = Vec::new();
            let mut earlier_key_addresses = Vec::new();
            for _ in 0..key_count {
                let (tree, earlier_tree) = drawn_prefix(&mut inputs);
                key_addresses.push(Address::wots_c_hash(tree, 0));
                earlier_key_addresses.push(earlier_address::Address::wots_c_hash(earlier_tree, 0));
            }
            let mut start_indexes = Vec::new();
            let mut step_counts = Vec::new();
            for _ in 0..chain_count {
                let start_index = inputs.below(LAST_INDEX + 1);
                let step_count = inputs.below(LAST_INDEX + 1 - start_index);
                start_indexes.push(u8::try_from(start_index).unwrap());
                step_counts.push(u8::try_from(step_count).unwrap());
            }
            let is_secret = drawn % 2 == 0;
            let walk = ChainWalk {
                key_addresses: &key_addresses,
                chains_per_key,
                start_indexes: &start_indexes,
                step_counts: &step_counts,
                secrecy: if is_secret {
                    Secrecy::Secret
                } else {
                    Secrecy::Public
                },
            };
            let earlier_walk = earlier_chains::ChainWalk {
                key_addresses: &earlier_key_addresses,
                chains_per_key,
                start_indexes: &start_indexes,
                step_counts: &step_counts,
                secrecy: if is_secret {
                    earlier_chains::Secrecy::Secret
                } else {
                    earlier_chains::Secrecy::Public
                },
            };
            let mut values = drawn_values(&mut inputs, chain_count);
            let mut earlier_values = values.clone();
            walk_chains::<MAX_WALKED_CHAINS>(&mut hashes.now, &walk, &mut values);
            earlier_chains::walk_chains::<MAX_WALKED_CHAINS>(
                &mut hashes.earlier,
                &earlier_walk,
                &mut earlier_values,
            );
            assert_eq!(values, earlier_values);
            hashes.assert_same_cost();
        }
    }
}

#[test]
fn neutral_one_time_keys_are_those_of_the_earlier_form() {
    let mut inputs = SeededInputs::new(9);
    for engine in every_engine() {
        let mut accepted_counters = 0;
        for _ in 0..DRAWN_PATHS {
            let mut hashes = BothHashes::new(engine, &mut inputs);
            let (leaf, earlier_leaf) = drawn_prefix(&mut inputs);

            let values: [HashValue; ONE_KEY_CHAINS] = std::array::from_fn(|_| inputs.array());
            let message: HashValue = inputs.array();
            let keypair_index = u32::from_be_bytes(inputs.array());
            assert_eq!(
                wots_tw_public_key_from_signature(
                    &mut hashes.now,
                    &values,
                    &message,
                    WotsTwKeyPair {
                        tree: leaf,
                        keypair_index
                    }
                ),
                earlier_wots::wots_tw_public_key_from_signature(
                    &mut hashes.earlier,
                    &values,
                    &message,
                    earlier_wots::WotsTwKeyPair {
                        tree: earlier_leaf,
                        keypair_index
                    }
                )
            );

            let chain_values: [HashValue; 32] = std::array::from_fn(|_| inputs.array());
            let chain_bytes: &[u8; 512] = chain_values.as_flattened().try_into().unwrap();
            let digest = inputs.array();
            for _ in 0..DRAWN_COUNTERS {
                let counter = u16::from_be_bytes(inputs.array());
                let key = wots_c_public_key_from_signature(
                    &mut hashes.now,
                    &WotsCSignature {
                        counter,
                        chain_values: chain_bytes,
                    },
                    &digest,
                    leaf,
                );
                let earlier_key = earlier_wots::wots_c_public_key_from_signature(
                    &mut hashes.earlier,
                    &earlier_wots::WotsCSignature {
                        counter,
                        chain_values: &chain_values,
                    },
                    &digest,
                    earlier_leaf,
                );
                assert_eq!(key.ok(), earlier_key.ok());
                accepted_counters += usize::from(key.is_ok());
            }
            hashes.assert_same_cost();
        }
        assert!(accepted_counters > DRAWN_PATHS / 2, "{accepted_counters}");
    }
}

#[test]
fn neutral_roots_are_those_of_the_earlier_form() {
    let mut inputs = SeededInputs::new(10);
    for engine in every_engine() {
        for _ in 0..DRAWN_PATHS {
            let mut hashes = BothHashes::new(engine, &mut inputs);
            let (tree, earlier_tree) = drawn_prefix(&mut inputs);
            let keypair_index = u32::try_from(inputs.below(512)).unwrap();

            let leaf_value: HashValue = inputs.array();
            let xmss_path: [HashValue; 9] = std::array::from_fn(|_| inputs.array());
            assert_eq!(
                xmss_root_from_leaf(&mut hashes.now, leaf_value, keypair_index, tree, &xmss_path),
                earlier_trees::xmss_root_from_leaf(
                    &mut hashes.earlier,
                    leaf_value,
                    keypair_index,
                    earlier_tree,
                    &xmss_path
                )
            );

            let leaf_depth = 1 + inputs.below(255);
            let height = u8::try_from(255 - leaf_depth).unwrap();
            let index = u32::from_be_bytes(inputs.array());
            let fxmss_path = drawn_values(&mut inputs, leaf_depth);
            assert_eq!(
                fxmss_root_from_leaf(
                    &mut hashes.now,
                    leaf_value,
                    FxmssLeaf { height, index },
                    fxmss_path.as_flattened()
                ),
                earlier_trees::fxmss_root_from_leaf(
                    &mut hashes.earlier,
                    leaf_value,
                    earlier_trees::FxmssLeaf { height, index },
                    &fxmss_path
                )
            );

            hashes.assert_same_cost();
        }
    }
}

#[test]
fn neutral_forests_are_those_of_the_earlier_form() {
    let mut inputs = SeededInputs::new(12);
    for engine in every_engine() {
        for _ in 0..DRAWN_PATHS {
            let mut hashes = BothHashes::new(engine, &mut inputs);
            let (tree, earlier_tree) = drawn_prefix(&mut inputs);
            let keypair_index = u32::try_from(inputs.below(512)).unwrap();
            let forest: [[HashValue; 14]; 10] =
                std::array::from_fn(|_| std::array::from_fn(|_| inputs.array()));
            let earlier_forest = std::array::from_fn(|tree_number| {
                let (preimage, path) = forest[tree_number].split_first().unwrap();
                earlier_trees::ForsTreeSignature {
                    preimage,
                    authentication_path: path.try_into().unwrap(),
                }
            });
            let fors_digest = inputs.array();
            assert_eq!(
                fors_public_key_from_signature(
                    &mut hashes.now,
                    &ForsSignature {
                        bytes: forest.as_flattened().as_flattened()
                    },
                    &fors_digest,
                    tree,
                    keypair_index
                ),
                earlier_trees::fors_public_key_from_signature(
                    &mut hashes.earlier,
                    &earlier_forest,
                    &fors_digest,
                    earlier_tree,
                    keypair_index
                )
            );
            hashes.assert_same_cost();
        }
    }
}
