// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The tweakable hash functions and the `PRF` of BIP 363 ("Tweakable Hash Functions",
//! "Pseudorandom Functions"), on a SHA-256 state that has absorbed `pk_seed`.
//!
//! Every one of them hashes `pk_seed + zeros(48) + ADRS + input` and keeps the first 16
//! bytes. The first block, `pk_seed + zeros(48)`, is the same for every call under one
//! key: it is absorbed once and the state is reused, as the BIP recommends
//! ("Implementation Notes": "This doubles performance"). `F`, `H`, `PRF` and `H_grind`
//! then fit in one more block each; `T_sl`, `T_sf` and `T_k` take several.

use crate::address::{Address, HASH_INDEX_OFFSET};
use crate::engine::{Block, HashEngine, HashValue, MAX_LANES, truncate_digest, truncated_digest};
use crate::params::{
    ADDRESS_SIZE_BYTES, HASH_SIZE_BYTES, SHA256_BLOCK_SIZE_BYTES, SHA256_DIGEST_SIZE_BYTES,
};
use crate::sha256_portable::{INITIAL_STATE, Sha256State};
use crate::sha256_stream::Sha256Stream;

/// Bytes of the `pk_seed` block: `pk_seed + zeros(48)` ("Padding").
const SEED_BLOCK_SIZE_BYTES: u64 = SHA256_BLOCK_SIZE_BYTES as u64;
/// The bytes `H_grind` keeps of its address: the prefix and the type ("`H_grind`").
pub(crate) const GRIND_ADDRESS_SIZE_BYTES: usize = 10;
/// The zeros `H_grind` puts before its counter, to align it on a schedule word.
const GRIND_COUNTER_ALIGNMENT_BYTES: usize = 8;
/// Bytes of the `H_grind` counter.
const GRIND_COUNTER_SIZE_BYTES: usize = 2;

/// Bytes after the `pk_seed` block for `F` and `PRF`: the address and one hash value.
const ONE_VALUE_TAIL_BYTES: usize = ADDRESS_SIZE_BYTES + HASH_SIZE_BYTES;
/// Bytes after the `pk_seed` block for `H`: the address and two hash values.
const TWO_VALUES_TAIL_BYTES: usize = ADDRESS_SIZE_BYTES + 2 * HASH_SIZE_BYTES;
/// Bytes after the `pk_seed` block for `H_grind`.
const GRIND_TAIL_BYTES: usize = GRIND_ADDRESS_SIZE_BYTES
    + SHA256_DIGEST_SIZE_BYTES
    + GRIND_COUNTER_ALIGNMENT_BYTES
    + GRIND_COUNTER_SIZE_BYTES;
/// Where the value of an `F` block starts: right after the address.
pub(crate) const F_VALUE_OFFSET: usize = ADDRESS_SIZE_BYTES;

/// The longest tail that still leaves room for the `0x80` byte and the 8-byte length
/// in the same block (FIPS 180-4, section 5.1.1): one compression per call.
const MAX_ONE_BLOCK_TAIL_BYTES: usize = SHA256_BLOCK_SIZE_BYTES - 9;
const _: () = assert!(ONE_VALUE_TAIL_BYTES <= MAX_ONE_BLOCK_TAIL_BYTES);
const _: () = assert!(TWO_VALUES_TAIL_BYTES <= MAX_ONE_BLOCK_TAIL_BYTES);
const _: () = assert!(GRIND_TAIL_BYTES <= MAX_ONE_BLOCK_TAIL_BYTES);

/// The tweakable hashes of one key: the engine, and the state after `pk_seed`.
#[derive(Debug, Clone)]
pub(crate) struct TweakableHash {
    hashing: HashEngine,
    seeded_state: Sha256State,
}

impl TweakableHash {
    /// Absorbs `pk_seed + zeros(48)` once (one compression).
    pub(crate) fn new(mut hashing: HashEngine, pk_seed: &HashValue) -> TweakableHash {
        let mut seed_block = [0; SHA256_BLOCK_SIZE_BYTES];
        copy_into(&mut seed_block, 0, pk_seed);
        let mut seeded_state = INITIAL_STATE;
        hashing.compress_block(&mut seeded_state, &seed_block);
        TweakableHash {
            hashing,
            seeded_state,
        }
    }

    /// The engine, for the hashes that do not start from the `pk_seed` state.
    pub(crate) fn hashing(&mut self) -> &mut HashEngine {
        &mut self.hashing
    }

    /// The same hashes for another thread: see [`HashEngine::with_no_compression_counted`].
    #[cfg(feature = "parallel")]
    pub(crate) fn with_no_compression_counted(&self) -> TweakableHash {
        TweakableHash {
            hashing: self.hashing.with_no_compression_counted(),
            seeded_state: self.seeded_state,
        }
    }

    /// See [`HashEngine::count_compressions`].
    #[cfg(feature = "parallel")]
    pub(crate) fn count_compressions(&mut self, compressions: u64) {
        self.hashing.count_compressions(compressions);
    }

    /// Compressions run so far, the `pk_seed` block included.
    pub(crate) fn compressions(&self) -> u64 {
        self.hashing.compressions()
    }

    /// `F` and `PRF`: one 16-byte input. (`PRF` takes `sk_seed` as its input.)
    pub(crate) fn chain_hash(&mut self, tweak: &Address, input: &HashValue) -> HashValue {
        let block = f_block(tweak, input);
        self.hash_one_block(&block)
    }

    /// `H`: two 16-byte children, left first.
    pub(crate) fn node_hash(
        &mut self,
        tweak: &Address,
        left: &HashValue,
        right: &HashValue,
    ) -> HashValue {
        let block = h_block(tweak, left, right);
        self.hash_one_block(&block)
    }

    /// `H_grind`: the first 10 address bytes, the digest, 8 zeros, the counter.
    pub(crate) fn grind_hash(
        &mut self,
        tweak: &Address,
        digest: &[u8; SHA256_DIGEST_SIZE_BYTES],
        counter: u16,
    ) -> HashValue {
        let block = grind_block(tweak, digest, counter);
        self.hash_one_block(&block)
    }

    /// `T_sl`, `T_sf` and `T_k`: an input of several blocks.
    pub(crate) fn compress_values(&mut self, tweak: &Address, input: &[u8]) -> HashValue {
        let mut stream = Sha256Stream::resume(self.seeded_state, SEED_BLOCK_SIZE_BYTES);
        stream.update(&mut self.hashing, tweak.as_bytes());
        stream.update(&mut self.hashing, input);
        let digest = stream.finalize(&mut self.hashing);
        truncate_digest(&digest)
    }

    /// `T_sl` or `T_sf` for several keys at once, their inputs of one length (560 or
    /// 512 bytes), as many keys side by side as the engine allows: key generation and
    /// signing compress public keys in groups.
    pub(crate) fn t_many(
        &mut self,
        addresses: &[Address],
        inputs: &[&[u8]],
        outputs: &mut [HashValue],
    ) {
        let lanes = addresses.iter().zip(inputs).zip(outputs.iter_mut());
        let mut group: [Option<TLane<'_>>; MAX_LANES] = [None, None, None, None];
        let mut filled = 0;
        for ((address, input), output) in lanes {
            if let Some(slot) = group.get_mut(filled) {
                *slot = Some(TLane {
                    address,
                    input,
                    output,
                });
                filled += 1;
            }
            if filled == MAX_LANES {
                self.t_group(&mut group);
                filled = 0;
            }
        }
        self.t_group(&mut group);
    }

    /// The `T` hashes of one group of lanes, then empties the group.
    fn t_group(&mut self, group: &mut [Option<TLane<'_>>; MAX_LANES]) {
        match group {
            [Some(first), Some(second), Some(third), Some(fourth)] => {
                self.t_lanes([first, second, third, fourth]);
            }
            [Some(first), Some(second), Some(third), None] => self.t_lanes([first, second, third]),
            [Some(first), Some(second), None, None] => self.t_lanes([first, second]),
            [Some(first), None, None, None] => self.t_lanes([first]),
            _ => {}
        }
        *group = [None, None, None, None];
    }

    /// `LANES` multi-block `T` hashes of one input length, interleaved.
    fn t_lanes<const LANES: usize>(&mut self, lanes: [&mut TLane<'_>; LANES]) {
        let mut block_groups = [[[0; SHA256_BLOCK_SIZE_BYTES]; LANES]; MAX_T_BLOCKS];
        let mut block_count = 0;
        for (lane_number, lane) in lanes.iter().enumerate() {
            let (lane_blocks, lane_block_count) = padded_t_blocks(lane.address, lane.input);
            block_count = lane_block_count;
            for (block_group, lane_block) in block_groups.iter_mut().zip(lane_blocks) {
                if let Some(slot) = block_group.get_mut(lane_number) {
                    *slot = lane_block;
                }
            }
        }
        let mut states = [self.seeded_state; LANES];
        let (used_groups, _) = block_groups.split_at(block_count.min(MAX_T_BLOCKS));
        self.hashing
            .compress_lane_sequences(&mut states, used_groups);
        for (lane, state) in lanes.into_iter().zip(&states) {
            *lane.output = truncated_digest(state);
        }
    }

    /// Hashes independent one-block tails, as many at once as the engine allows.
    pub(crate) fn hash_blocks(&mut self, blocks: &[Block], outputs: &mut [HashValue]) {
        self.hashing
            .hash_from_state(&self.seeded_state, blocks, outputs);
    }

    /// See [`HashEngine::does_whole`]. Only the engines that do whole constructions are asked here.
    #[cfg(any(
        all(test, any(feature = "arm-sha2", feature = "x86-sha-ni")),
        all(
            feature = "arm-sha2",
            target_arch = "aarch64",
            target_endian = "little"
        ),
        all(feature = "x86-avx2", target_arch = "x86_64")
    ))]
    pub(crate) fn does_whole(&mut self, work: crate::whole_work::Work<'_>) -> bool {
        self.hashing.does_whole(&self.seeded_state, work)
    }

    fn hash_one_block(&mut self, block: &Block) -> HashValue {
        self.hashing
            .hash_block_from_state(&self.seeded_state, block)
    }
}

/// One lane of [`TweakableHash::t_many`].
struct TLane<'lane> {
    address: &'lane Address,
    input: &'lane [u8],
    output: &'lane mut HashValue,
}

/// The most blocks a `T` input takes after the `pk_seed` block: `T_sl`, 22 + 560 bytes
/// and at least 9 bytes of padding, in 10 blocks.
const MAX_T_BLOCKS: usize = 10;

/// The blocks after `pk_seed` of a `T` input: the address, the input and the padding
/// of FIPS 180-4, section 5.1.1; with their count.
fn padded_t_blocks(address: &Address, input: &[u8]) -> ([Block; MAX_T_BLOCKS], usize) {
    let tail_len_bytes = ADDRESS_SIZE_BYTES + input.len();
    let block_count = (tail_len_bytes + 9).div_ceil(SHA256_BLOCK_SIZE_BYTES);
    let message_len_bits = ((SHA256_BLOCK_SIZE_BYTES + tail_len_bytes) * 8) as u64;
    let mut padded = [0; MAX_T_BLOCKS * SHA256_BLOCK_SIZE_BYTES];
    let length_offset = block_count * SHA256_BLOCK_SIZE_BYTES - 8;
    let tail = address.as_bytes().iter().chain(input).chain(&[0x80]);
    for (slot, byte) in padded.iter_mut().zip(tail) {
        *slot = *byte;
    }
    let length_slot = padded.iter_mut().skip(length_offset);
    for (slot, byte) in length_slot.zip(message_len_bits.to_be_bytes()) {
        *slot = byte;
    }
    let (blocks, _) = padded.as_chunks::<SHA256_BLOCK_SIZE_BYTES>();
    let mut fixed_blocks = [[0; SHA256_BLOCK_SIZE_BYTES]; MAX_T_BLOCKS];
    for (fixed_block, block) in fixed_blocks.iter_mut().zip(blocks) {
        *fixed_block = *block;
    }
    (fixed_blocks, block_count.min(MAX_T_BLOCKS))
}

/// The block of `F` or `PRF`: the address, the 16-byte input, the padding.
pub(crate) fn f_block(tweak: &Address, input: &HashValue) -> Block {
    let mut block = ONE_VALUE_BLOCK_TEMPLATE;
    copy_into(&mut block, 0, tweak.as_bytes());
    copy_into(&mut block, F_VALUE_OFFSET, input);
    block
}

/// The block of `H`: the address, the left child, the right child, the padding.
pub(crate) fn h_block(tweak: &Address, left: &HashValue, right: &HashValue) -> Block {
    let mut block = TWO_VALUES_BLOCK_TEMPLATE;
    copy_into(&mut block, 0, tweak.as_bytes());
    copy_into(&mut block, ADDRESS_SIZE_BYTES, left);
    copy_into(&mut block, ADDRESS_SIZE_BYTES + HASH_SIZE_BYTES, right);
    block
}

/// The block of `H_grind`.
pub(crate) fn grind_block(
    tweak: &Address,
    digest: &[u8; SHA256_DIGEST_SIZE_BYTES],
    counter: u16,
) -> Block {
    let mut block = GRIND_BLOCK_TEMPLATE;
    copy_into(&mut block, 0, &tweak.as_bytes()[..GRIND_ADDRESS_SIZE_BYTES]);
    copy_into(&mut block, GRIND_ADDRESS_SIZE_BYTES, digest);
    let counter_offset = GRIND_TAIL_BYTES - GRIND_COUNTER_SIZE_BYTES;
    copy_into(&mut block, counter_offset, &counter.to_be_bytes());
    block
}

/// Replaces the hash index and the value of an `F` block: the next step of a chain.
pub(crate) fn set_chain_step(block: &mut Block, hash_index: u32, value: &HashValue) {
    copy_into(block, HASH_INDEX_OFFSET, &hash_index.to_be_bytes());
    copy_into(block, F_VALUE_OFFSET, value);
}

/// The value of an `F` block.
pub(crate) fn chain_value(block: &Block) -> HashValue {
    let mut value = [0; HASH_SIZE_BYTES];
    value.copy_from_slice(&block[F_VALUE_OFFSET..F_VALUE_OFFSET + HASH_SIZE_BYTES]);
    value
}

/// Copies `bytes` into `block` from `offset` on. Every layout of this module keeps its
/// writes inside the block (the assertions on the tail sizes above).
#[expect(clippy::indexing_slicing, reason = "every layout fits its block")]
fn copy_into(block: &mut Block, offset: usize, bytes: &[u8]) {
    block[offset..offset + bytes.len()].copy_from_slice(bytes);
}

/// A block whose tail of `tail_len_bytes` bytes is still zero, padded as the last block
/// of a message of `64 + tail_len_bytes` bytes (FIPS 180-4, section 5.1.1).
#[expect(
    clippy::indexing_slicing,
    reason = "evaluated at compile time only: an index out of bounds is a build error"
)]
const fn one_block_template(tail_len_bytes: usize) -> Block {
    let mut block = [0; SHA256_BLOCK_SIZE_BYTES];
    block[tail_len_bytes] = 0x80;
    let message_len_bits = ((SHA256_BLOCK_SIZE_BYTES + tail_len_bytes) * 8) as u64;
    let length_field = message_len_bits.to_be_bytes();
    let mut position = 0;
    while position < length_field.len() {
        block[SHA256_BLOCK_SIZE_BYTES - length_field.len() + position] = length_field[position];
        position += 1;
    }
    block
}

const ONE_VALUE_BLOCK_TEMPLATE: Block = one_block_template(ONE_VALUE_TAIL_BYTES);
const TWO_VALUES_BLOCK_TEMPLATE: Block = one_block_template(TWO_VALUES_TAIL_BYTES);
const GRIND_BLOCK_TEMPLATE: Block = one_block_template(GRIND_TAIL_BYTES);

#[cfg(test)]
mod tests {
    use proptest::prelude::{ProptestConfig, any, proptest};
    use sha2::{Digest as _, Sha256};

    use super::TweakableHash;
    use crate::address::{Address, AddressPrefix, ForsNode};
    use crate::engine::HashEngine;
    use crate::sha256_stream::tests::every_engine;

    /// `sha256(pk_seed + zeros(48) + ADRS + input)[:16]`, the BIP's definition, on
    /// `RustCrypto`'s SHA-256.
    fn by_definition(pk_seed: &[u8; 16], address: &[u8], input: &[u8]) -> [u8; 16] {
        let digest = Sha256::digest([pk_seed.as_slice(), &[0; 48], address, input].concat());
        digest[..16].try_into().unwrap()
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        /// The cached `pk_seed` state and the prepared padding give the definitions'
        /// outputs, one compression each for `F`, `H` and `H_grind`.
        #[test]
        fn derived_one_block_functions_equal_their_definitions(
            pk_seed in any::<[u8; 16]>(),
            height in any::<u8>(),
            index in any::<u64>(),
            left in any::<[u8; 16]>(),
            right in any::<[u8; 16]>(),
            digest in any::<[u8; 32]>(),
            counter in any::<u16>(),
        ) {
            let prefix = AddressPrefix { height, index };
            for engine in every_engine() {
                let mut hashes = TweakableHash::new(HashEngine::new(engine), &pk_seed);
                let chain_address = Address::wots_c_hash(prefix, 7);
                let f_output = hashes.chain_hash(&chain_address, &left);
                assert_eq!(f_output, by_definition(&pk_seed, chain_address.as_bytes(), &left));
                let node_address = Address::fxmss_tree(prefix);
                let h_output = hashes.node_hash(&node_address, &left, &right);
                let children = [left, right].concat();
                assert_eq!(h_output, by_definition(&pk_seed, node_address.as_bytes(), &children));
                let grind_address = Address::wots_c_grind(prefix);
                let grind_input = [&digest[..], &[0; 8], &counter.to_be_bytes()].concat();
                let expected_grind = by_definition(&pk_seed, &grind_address.as_bytes()[..10], &grind_input);
                assert_eq!(hashes.grind_hash(&grind_address, &digest, counter), expected_grind);
                assert_eq!(hashes.compressions(), 1 + 3);
            }
        }

        /// The multi-block `T` functions, for the three input sizes of the BIP.
        #[test]
        fn derived_multi_block_functions_equal_their_definitions(
            pk_seed in any::<[u8; 16]>(),
            input_seed in any::<u8>(),
        ) {
            let prefix = AddressPrefix { height: 4, index: 77 };
            for input_len_bytes in [160, 512, 560] {
                let input: Vec<u8> = (0..input_len_bytes).map(|position: usize| u8::try_from(position % 256).unwrap() ^ input_seed).collect();
                let address = Address::fors_roots(prefix, 3);
                for engine in every_engine() {
                    let mut hashes = TweakableHash::new(HashEngine::new(engine), &pk_seed);
                    let output = hashes.compress_values(&address, &input);
                    assert_eq!(output, by_definition(&pk_seed, address.as_bytes(), &input));
                }
            }
        }
    }

    /// The payload layouts of "ADRS Payloads", byte for byte.
    #[test]
    fn passing_address_layouts_follow_the_bip_tables() {
        let prefix = AddressPrefix {
            height: 0xAB,
            index: 0x0102_0304_0506_0708,
        };
        let common = [0xAB, 1, 2, 3, 4, 5, 6, 7, 8];
        let cases: [(Address, u8, [u8; 12]); 5] = [
            (
                Address::wots_tw_hash(prefix, 0x11, 0x22),
                0,
                [0, 0, 0, 0x11, 0, 0, 0, 0x22, 0, 0, 0, 0],
            ),
            (
                Address::xmss_tree(prefix, 5, 9),
                2,
                [0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 9],
            ),
            (
                Address::fors_tree(
                    prefix,
                    3,
                    ForsNode {
                        height: 13,
                        index: 0x1234,
                    },
                ),
                3,
                [0, 0, 0, 3, 0, 0, 0, 13, 0, 0, 0x12, 0x34],
            ),
            (
                Address::wots_c_prf(prefix, [1, 20], 31),
                21,
                [1, 20, 0, 0, 0, 0, 0, 31, 0, 0, 0, 0],
            ),
            (
                Address::fors_prf(prefix, 2, 70),
                6,
                [0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 70],
            ),
        ];
        for (address, type_byte, payload) in cases {
            let expected = [&common[..], &[type_byte], &payload].concat();
            assert_eq!(address.as_bytes().to_vec(), expected);
        }
    }
}
