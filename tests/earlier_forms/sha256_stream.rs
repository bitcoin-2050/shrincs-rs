// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Incremental SHA-256 (FIPS 180-4, sections 5.1.1 and 6.2) and HMAC-SHA256 (RFC 2104),
//! over a counting [`HashEngine`].
//!
//! Used for the inputs longer than one block: the message digests `H_msg_sl` and
//! `H_msg_sf`, the multi-block tweakable hashes `T_sl`, `T_sf` and `T_k`, and the
//! message pseudorandom functions `PRF_msg_sl` and `PRF_msg_sf` (BIP 363, "Hash and
//! Pseudorandom Functions").

use crate::earlier_forms::engine::{Block, HashEngine};
use crate::earlier_forms::sha256_portable::{INITIAL_STATE, Sha256State};
use crate::params::{SHA256_BLOCK_SIZE_BYTES, SHA256_DIGEST_SIZE_BYTES};
use crate::secret::wipe;

/// Section 5.1.1: the bit `1` right after the message.
const PADDING_START_BYTE: u8 = 0x80;
/// Section 5.1.1: the message length, in bits, as a 64-bit big-endian number.
const LENGTH_FIELD_SIZE_BYTES: usize = 8;
/// Where the length field starts in the last block.
const LENGTH_FIELD_OFFSET: usize = SHA256_BLOCK_SIZE_BYTES - LENGTH_FIELD_SIZE_BYTES;
const BITS_PER_BYTE: u64 = 8;
/// RFC 2104, section 2: the inner and outer pad bytes.
const HMAC_INNER_PAD_BYTE: u8 = 0x36;
const HMAC_OUTER_PAD_BYTE: u8 = 0x5c;

/// A SHA-256 computation in progress.
#[derive(Debug, Clone)]
pub(crate) struct Sha256Stream {
    state: Sha256State,
    pending: Block,
    pending_len_bytes: usize,
    absorbed_len_bytes: u64,
}

impl Sha256Stream {
    /// A computation with no input yet.
    pub(crate) fn new() -> Sha256Stream {
        Sha256Stream::resume(INITIAL_STATE, 0)
    }

    /// A computation that has already absorbed `absorbed_len_bytes` bytes, a whole number
    /// of blocks, into `state`: the cached `pk_seed` block of the tweakable hashes.
    pub(crate) fn resume(state: Sha256State, absorbed_len_bytes: u64) -> Sha256Stream {
        Sha256Stream {
            state,
            pending: [0; SHA256_BLOCK_SIZE_BYTES],
            pending_len_bytes: 0,
            absorbed_len_bytes,
        }
    }

    /// Appends `data` to the message.
    pub(crate) fn update(&mut self, engine: &mut HashEngine, data: &[u8]) {
        // Lossless: no slice is longer than `u64::MAX` bytes on a supported target.
        self.absorbed_len_bytes = self.absorbed_len_bytes.wrapping_add(data.len() as u64);
        let mut remaining = data;
        if self.pending_len_bytes > 0 {
            remaining = self.fill_pending(remaining);
            if self.pending_len_bytes < SHA256_BLOCK_SIZE_BYTES {
                return;
            }
            engine.compress_block(&mut self.state, &self.pending);
            self.pending_len_bytes = 0;
        }
        // Whole blocks go to the engine straight from `data`, without a copy.
        let (whole_blocks, tail) = remaining.as_chunks::<SHA256_BLOCK_SIZE_BYTES>();
        if !whole_blocks.is_empty() {
            engine.compress_blocks(&mut self.state, whole_blocks);
        }
        let not_stored = self.fill_pending(tail);
        debug_assert!(
            not_stored.is_empty(),
            "a tail shorter than a block fits the empty pending block"
        );
    }

    /// Copies the start of `data` into the pending block; returns the rest.
    fn fill_pending<'data>(&mut self, data: &'data [u8]) -> &'data [u8] {
        let free_space = self.pending.iter_mut().skip(self.pending_len_bytes);
        let mut copied_len_bytes = 0;
        for (slot, byte) in free_space.zip(data) {
            *slot = *byte;
            copied_len_bytes += 1;
        }
        self.pending_len_bytes += copied_len_bytes;
        data.get(copied_len_bytes..).unwrap_or_default()
    }

    /// Pads the message (section 5.1.1) and returns the digest.
    pub(crate) fn finalize(mut self, engine: &mut HashEngine) -> [u8; SHA256_DIGEST_SIZE_BYTES] {
        let message_len_bits = self.absorbed_len_bytes.wrapping_mul(BITS_PER_BYTE);
        let (padding, padding_len_bytes) = padding(self.pending_len_bytes, message_len_bits);
        let (padding, _) = padding.split_at(padding_len_bytes);
        self.update(engine, padding);
        state_to_digest(&self.state)
    }
}

/// Section 5.1.1: the `0x80` byte, the zeros that end the padded message on a block
/// boundary, and the length field; with its length in bytes (9 to 72).
fn padding(pending_len_bytes: usize, message_len_bits: u64) -> (PaddingBytes, usize) {
    let used_in_last_block = (pending_len_bytes + 1) % SHA256_BLOCK_SIZE_BYTES;
    let zero_len_bytes = (LENGTH_FIELD_OFFSET + SHA256_BLOCK_SIZE_BYTES - used_in_last_block)
        % SHA256_BLOCK_SIZE_BYTES;
    let mut padding = [0; MAX_PADDING_LEN_BYTES];
    let (start_byte, after_start) = padding.split_at_mut(1);
    start_byte.fill(PADDING_START_BYTE);
    let (_, length_slot) = after_start.split_at_mut(zero_len_bytes);
    let length_field = message_len_bits.to_be_bytes();
    for (slot, byte) in length_slot.iter_mut().zip(length_field) {
        *slot = byte;
    }
    (padding, 1 + zero_len_bytes + LENGTH_FIELD_SIZE_BYTES)
}

/// The longest padding: a pending block of 56 to 63 bytes needs a whole extra block.
const MAX_PADDING_LEN_BYTES: usize = SHA256_BLOCK_SIZE_BYTES + LENGTH_FIELD_SIZE_BYTES;
type PaddingBytes = [u8; MAX_PADDING_LEN_BYTES];

/// Section 6.2.2, step 4: the digest, the state words in big-endian order.
pub(crate) fn state_to_digest(state: &Sha256State) -> [u8; SHA256_DIGEST_SIZE_BYTES] {
    let mut digest = [0; SHA256_DIGEST_SIZE_BYTES];
    let (digest_words, _) = digest.as_chunks_mut::<4>();
    for (digest_word, state_word) in digest_words.iter_mut().zip(state) {
        *digest_word = state_word.to_be_bytes();
    }
    digest
}

/// SHA-256 of the concatenation of `parts`.
pub(crate) fn sha256_of_parts(
    engine: &mut HashEngine,
    parts: &[&[u8]],
) -> [u8; SHA256_DIGEST_SIZE_BYTES] {
    let mut stream = Sha256Stream::new();
    for part in parts {
        stream.update(engine, part);
    }
    stream.finalize(engine)
}

/// HMAC-SHA256 of the concatenation of `message_parts` (RFC 2104; `hmac_sha256` of the
/// BIP), under a key of at most one block given already padded with zeros to 64 bytes,
/// `key + zeros(64 - len(key))`: the BIP's keys are 16 and 64 bytes long.
pub(crate) fn hmac_sha256(
    engine: &mut HashEngine,
    zero_padded_key: &Block,
    message_parts: &[&[u8]],
) -> [u8; SHA256_DIGEST_SIZE_BYTES] {
    let mut inner_pad = xor_with_pad(zero_padded_key, HMAC_INNER_PAD_BYTE);
    let mut inner = Sha256Stream::new();
    inner.update(engine, &inner_pad);
    wipe(&mut inner_pad);
    for part in message_parts {
        inner.update(engine, part);
    }
    let inner_digest = inner.finalize(engine);
    let mut outer_pad = xor_with_pad(zero_padded_key, HMAC_OUTER_PAD_BYTE);
    let tag = sha256_of_parts(engine, &[&outer_pad, &inner_digest]);
    wipe(&mut outer_pad);
    tag
}

/// `xor(padded_key, replicate(pad_byte, 64))`.
fn xor_with_pad(zero_padded_key: &Block, pad_byte: u8) -> Block {
    let mut padded = *zero_padded_key;
    for padded_byte in &mut padded {
        *padded_byte ^= pad_byte;
    }
    padded
}
