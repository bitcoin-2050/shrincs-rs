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

use crate::earlier_forms::address::{Address, HASH_INDEX_OFFSET};
use crate::earlier_forms::engine::{
    Block, HashEngine, HashValue, MAX_LANES, truncate_digest, truncated_digest,
};
use crate::earlier_forms::sha256_portable::{INITIAL_STATE, Sha256State};
use crate::earlier_forms::sha256_stream::Sha256Stream;
use crate::params::{
    ADDRESS_SIZE_BYTES, HASH_SIZE_BYTES, SHA256_BLOCK_SIZE_BYTES, SHA256_DIGEST_SIZE_BYTES,
};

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

    /// Compressions run so far, the `pk_seed` block included.
    pub(crate) fn compressions(&self) -> u64 {
        self.hashing.compressions()
    }

    /// `F` and `PRF`: one 16-byte input. (`PRF` takes `sk_seed` as its input.)
    pub(crate) fn chain_hash(&mut self, address: &Address, input: &HashValue) -> HashValue {
        let block = f_block(address, input);
        self.hash_one_block(&block)
    }

    /// `H`: two 16-byte children, left first.
    pub(crate) fn node_hash(
        &mut self,
        address: &Address,
        left: &HashValue,
        right: &HashValue,
    ) -> HashValue {
        let block = h_block(address, left, right);
        self.hash_one_block(&block)
    }

    /// `H_grind`: the first 10 address bytes, the digest, 8 zeros, the counter.
    pub(crate) fn grind_hash(
        &mut self,
        address: &Address,
        digest: &[u8; SHA256_DIGEST_SIZE_BYTES],
        counter: u16,
    ) -> HashValue {
        let block = grind_block(address, digest, counter);
        self.hash_one_block(&block)
    }

    /// `T_sl`, `T_sf` and `T_k`: an input of several blocks.
    pub(crate) fn compress_values(&mut self, address: &Address, input: &[u8]) -> HashValue {
        let mut stream = Sha256Stream::resume(self.seeded_state, SEED_BLOCK_SIZE_BYTES);
        stream.update(&mut self.hashing, address.as_bytes());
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

    fn hash_one_block(&mut self, block: &Block) -> HashValue {
        let mut output = [[0; HASH_SIZE_BYTES]; 1];
        self.hashing
            .hash_from_state(&self.seeded_state, std::slice::from_ref(block), &mut output);
        let [value] = output;
        value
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
pub(crate) fn f_block(address: &Address, input: &HashValue) -> Block {
    let mut block = ONE_VALUE_BLOCK_TEMPLATE;
    copy_into(&mut block, 0, address.as_bytes());
    copy_into(&mut block, F_VALUE_OFFSET, input);
    block
}

/// The block of `H`: the address, the left child, the right child, the padding.
pub(crate) fn h_block(address: &Address, left: &HashValue, right: &HashValue) -> Block {
    let mut block = TWO_VALUES_BLOCK_TEMPLATE;
    copy_into(&mut block, 0, address.as_bytes());
    copy_into(&mut block, ADDRESS_SIZE_BYTES, left);
    copy_into(&mut block, ADDRESS_SIZE_BYTES + HASH_SIZE_BYTES, right);
    block
}

/// The block of `H_grind`.
pub(crate) fn grind_block(
    address: &Address,
    digest: &[u8; SHA256_DIGEST_SIZE_BYTES],
    counter: u16,
) -> Block {
    let mut block = GRIND_BLOCK_TEMPLATE;
    let address_bytes = address.as_bytes();
    let (grind_address, _) = address_bytes.split_at(GRIND_ADDRESS_SIZE_BYTES);
    copy_into(&mut block, 0, grind_address);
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
    let (_, from_value) = block.split_at(F_VALUE_OFFSET);
    let mut value = [0; HASH_SIZE_BYTES];
    if let Some(value_bytes) = from_value.first_chunk::<HASH_SIZE_BYTES>() {
        value = *value_bytes;
    }
    value
}

/// Copies `bytes` into `block` from `offset` on. Every layout of this module keeps its
/// writes inside the block (the assertions on the tail sizes above).
fn copy_into(block: &mut Block, offset: usize, bytes: &[u8]) {
    let destination = block.get_mut(offset..offset + bytes.len());
    debug_assert!(destination.is_some(), "every layout fits its block");
    if let Some(destination) = destination {
        destination.copy_from_slice(bytes);
    }
}

/// A block whose tail of `tail_len_bytes` bytes is still zero, padded as the last block
/// of a message of `64 + tail_len_bytes` bytes (FIPS 180-4, section 5.1.1).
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
