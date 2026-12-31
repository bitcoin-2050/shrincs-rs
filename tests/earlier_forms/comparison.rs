// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The two forms side by side, on inputs drawn from a fixed seed: the same inputs on every machine
//! and at every run.

use super::{
    address as earlier_address, engine as earlier_engine, sha256_portable as earlier_sha256,
    sha256_stream as earlier, tweakable as earlier_tweakable,
};
use crate::address::{Address, AddressPrefix};
use crate::engine::{Block, HashEngine, HashValue, Sha256Engine};
use crate::sha256_portable::{self, Sha256State};
use crate::sha256_stream::{Sha256Stream, hmac_sha256, sha256_of_parts};
use crate::tweakable::{self, TweakableHash};

/// How many inputs each comparison draws.
const DRAWN_INPUTS: usize = 2_000;
/// Longer than four blocks: every way of filling, passing and leaving a pending block.
const MAX_PART_LEN_BYTES: usize = 300;

/// `SplitMix64` (Steele, Lea and Flood, "Fast Splittable Pseudorandom Number Generators", 2014): a
/// small generator whose seed is written in the test.
pub(super) struct SeededInputs {
    state: u64,
}

impl SeededInputs {
    pub(super) fn new(seed: u64) -> SeededInputs {
        SeededInputs { state: seed }
    }

    pub(super) fn next_number(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.state;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }

    /// A number below `limit`.
    pub(super) fn below(&mut self, limit: usize) -> usize {
        usize::try_from(self.next_number() % u64::try_from(limit).unwrap()).unwrap()
    }

    pub(super) fn bytes(&mut self, length: usize) -> Vec<u8> {
        std::iter::repeat_with(|| self.next_number().to_le_bytes()[0])
            .take(length)
            .collect()
    }

    pub(super) fn array<const LENGTH: usize>(&mut self) -> [u8; LENGTH] {
        self.bytes(LENGTH).try_into().unwrap()
    }

    fn state(&mut self) -> Sha256State {
        std::array::from_fn(|_| u32::from_le_bytes(self.array()))
    }

    /// Zero to eight parts, some of them empty or a whole number of blocks long.
    fn parts(&mut self) -> Vec<Vec<u8>> {
        let part_count = self.below(9);
        let mut parts = Vec::with_capacity(part_count);
        for _ in 0..part_count {
            let length = match self.below(4) {
                0 => 0,
                1 => 64 * self.below(5),
                _ => self.below(MAX_PART_LEN_BYTES),
            };
            parts.push(self.bytes(length));
        }
        parts
    }
}

pub(super) fn earlier_engine_of(engine: Sha256Engine) -> earlier_engine::HashEngine {
    let same_engine = if engine == Sha256Engine::portable() {
        earlier_engine::Sha256Engine::portable()
    } else {
        earlier_engine::Sha256Engine::fastest()
    };
    earlier_engine::HashEngine::new(same_engine)
}

#[test]
fn neutral_compressions_give_what_their_earlier_forms_gave() {
    let mut inputs = SeededInputs::new(1);
    for _ in 0..DRAWN_INPUTS {
        let start_states = [inputs.state(), inputs.state()];
        let blocks: [Block; 2] = [inputs.array(), inputs.array()];

        let mut state = start_states[0];
        sha256_portable::compress_block(&mut state, &blocks[0]);
        let mut earlier_state = start_states[0];
        earlier_sha256::compress_block(&mut earlier_state, &blocks[0]);
        assert_eq!(state, earlier_state);

        let mut states = start_states;
        sha256_portable::compress_two_blocks(&mut states, &blocks);
        let mut earlier_states = start_states;
        earlier_sha256::compress_two_blocks(&mut earlier_states, &blocks);
        assert_eq!(states, earlier_states);
    }
}

#[test]
fn neutral_digests_of_parts_are_those_of_the_earlier_stream() {
    let mut inputs = SeededInputs::new(2);
    for engine in crate::sha256_stream::tests::every_engine() {
        for _ in 0..DRAWN_INPUTS {
            let parts = inputs.parts();
            let borrowed_parts: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
            let mut hashing = HashEngine::new(engine);
            let mut earlier_hashing = earlier_engine_of(engine);
            assert_eq!(
                sha256_of_parts(&mut hashing, &borrowed_parts),
                earlier::sha256_of_parts(&mut earlier_hashing, &borrowed_parts)
            );
            assert_eq!(hashing.compressions(), earlier_hashing.compressions());
        }
    }
}

#[test]
fn neutral_resumed_streams_are_those_of_the_earlier_form() {
    let mut inputs = SeededInputs::new(3);
    for engine in crate::sha256_stream::tests::every_engine() {
        for _ in 0..DRAWN_INPUTS {
            let start_state = inputs.state();
            let absorbed_len_bytes = 64 * u64::try_from(inputs.below(1_000)).unwrap();
            let mut hashing = HashEngine::new(engine);
            let mut earlier_hashing = earlier_engine_of(engine);
            let mut stream = Sha256Stream::resume(start_state, absorbed_len_bytes);
            let mut earlier_stream = earlier::Sha256Stream::resume(start_state, absorbed_len_bytes);
            for part in inputs.parts() {
                stream.update(&mut hashing, &part);
                earlier_stream.update(&mut earlier_hashing, &part);
            }
            assert_eq!(
                stream.finalize(&mut hashing),
                earlier_stream.finalize(&mut earlier_hashing)
            );
            assert_eq!(hashing.compressions(), earlier_hashing.compressions());
        }
    }
}

#[test]
fn neutral_hmac_tags_are_those_of_the_earlier_form() {
    let mut inputs = SeededInputs::new(4);
    for engine in crate::sha256_stream::tests::every_engine() {
        for _ in 0..DRAWN_INPUTS {
            let key: Block = inputs.array();
            let parts = inputs.parts();
            let borrowed_parts: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
            let mut hashing = HashEngine::new(engine);
            let mut earlier_hashing = earlier_engine_of(engine);
            assert_eq!(
                hmac_sha256(&mut hashing, &key, &borrowed_parts),
                earlier::hmac_sha256(&mut earlier_hashing, &key, &borrowed_parts)
            );
            assert_eq!(hashing.compressions(), earlier_hashing.compressions());
        }
    }
}

/// The same address, written by the two forms.
fn drawn_address(inputs: &mut SeededInputs) -> (Address, earlier_address::Address) {
    let height = inputs.array::<1>()[0];
    let index = inputs.next_number();
    let word = u32::from_be_bytes(inputs.array());
    let now = AddressPrefix { height, index };
    let earlier = earlier_address::AddressPrefix { height, index };
    match inputs.below(5) {
        0 => (
            Address::wots_c_hash(now, word),
            earlier_address::Address::wots_c_hash(earlier, word),
        ),
        1 => (
            Address::wots_c_hash(now, 0).with_chain_index(word),
            earlier_address::Address::wots_c_hash(earlier, 0).with_chain_index(word),
        ),
        2 => (
            Address::wots_c_public_key(now),
            earlier_address::Address::wots_c_public_key(earlier),
        ),
        3 => (
            Address::wots_c_grind(now),
            earlier_address::Address::wots_c_grind(earlier),
        ),
        _ => (
            Address::fxmss_tree(now),
            earlier_address::Address::fxmss_tree(earlier),
        ),
    }
}

#[test]
fn neutral_hashes_of_a_key_are_those_of_the_earlier_form() {
    let mut inputs = SeededInputs::new(5);
    for engine in crate::sha256_stream::tests::every_engine() {
        for _ in 0..DRAWN_INPUTS {
            let pk_seed: HashValue = inputs.array();
            let mut hashes = TweakableHash::new(HashEngine::new(engine), &pk_seed);
            let mut earlier_hashes =
                earlier_tweakable::TweakableHash::new(earlier_engine_of(engine), &pk_seed);
            let (address, earlier_address) = drawn_address(&mut inputs);
            assert_eq!(address.as_bytes(), earlier_address.as_bytes());

            let (left, right): (HashValue, HashValue) = (inputs.array(), inputs.array());
            assert_eq!(
                hashes.node_hash(&address, &left, &right),
                earlier_hashes.node_hash(&earlier_address, &left, &right)
            );
            let digest = inputs.array();
            let counter = u16::from_be_bytes(inputs.array());
            assert_eq!(
                hashes.grind_hash(&address, &digest, counter),
                earlier_hashes.grind_hash(&earlier_address, &digest, counter)
            );
            let input_length = inputs.below(MAX_PART_LEN_BYTES);
            let input = inputs.bytes(input_length);
            assert_eq!(
                hashes.compress_values(&address, &input),
                earlier_hashes.compress_values(&earlier_address, &input)
            );
            assert_eq!(hashes.compressions(), earlier_hashes.compressions());
        }
    }
}

#[test]
fn neutral_blocks_of_chains_are_those_of_the_earlier_form() {
    let mut inputs = SeededInputs::new(6);
    for engine in crate::sha256_stream::tests::every_engine() {
        for _ in 0..DRAWN_INPUTS {
            let pk_seed: HashValue = inputs.array();
            let mut hashes = TweakableHash::new(HashEngine::new(engine), &pk_seed);
            let mut earlier_hashes =
                earlier_tweakable::TweakableHash::new(earlier_engine_of(engine), &pk_seed);
            // Two groups of four lanes at most, and every remainder.
            let block_count = inputs.below(12);
            let mut blocks = Vec::with_capacity(block_count);
            let mut earlier_blocks = Vec::with_capacity(block_count);
            for _ in 0..block_count {
                let (address, earlier_address) = drawn_address(&mut inputs);
                let (first_value, next_value): (HashValue, HashValue) =
                    (inputs.array(), inputs.array());
                let hash_index = u32::from_be_bytes(inputs.array());
                let mut block = tweakable::f_block(&address, &first_value);
                tweakable::set_chain_step(&mut block, hash_index, &next_value);
                assert_eq!(tweakable::chain_value(&block), next_value);
                let mut earlier_block = earlier_tweakable::f_block(&earlier_address, &first_value);
                earlier_tweakable::set_chain_step(&mut earlier_block, hash_index, &next_value);
                blocks.push(block);
                earlier_blocks.push(earlier_block);
            }
            assert_eq!(blocks, earlier_blocks);

            let mut outputs = vec![[0; 16]; block_count];
            hashes.hash_blocks(&blocks, &mut outputs);
            let mut earlier_outputs = vec![[0; 16]; block_count];
            earlier_hashes.hash_blocks(&earlier_blocks, &mut earlier_outputs);
            assert_eq!(outputs, earlier_outputs);
            assert_eq!(hashes.compressions(), earlier_hashes.compressions());
        }
    }
}
