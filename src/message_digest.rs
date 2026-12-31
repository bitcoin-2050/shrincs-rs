// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The message digests of the two paths (BIP 363, "Message Digest Functions"), and how
//! each path binds the message to the other half of the key and to the context.

use crate::engine::{HashEngine, HashValue, truncate_digest};
use crate::params::{
    FORS_DIGEST_SIZE_BYTES, MAX_CONTEXT_SIZE_BYTES, SHA256_BLOCK_SIZE_BYTES,
    SHA256_DIGEST_SIZE_BYTES, SPHX_DIGEST_PREFIX_SIZE_BYTES, SPHX_DIGEST_TREE_INDEX_SIZE_BYTES,
    SPHX_TREE_INDEX_BITS, SPHX_XMSS_HEIGHT,
};
use crate::secret::wipe;
use crate::sha256_stream::{Sha256Stream, hmac_sha256};

/// The SLH-DSA message prefix: a zero byte, then the context length
/// (`slh_dsa_sign`, `contextualized_msg`; FIPS 205, Algorithm 22, line 8).
const PURE_SIGNATURE_DOMAIN_BYTE: u8 = 0;
/// `H_msg_sl` ends with four zero bytes: the counter of the first MGF1-SHA-256 block.
const MGF1_FIRST_COUNTER: [u8; 4] = [0; 4];
/// Bytes of an encoded FXMSS leaf position: the height byte, then the index on 8 bytes
/// ("`PRF_msg_sf`", footnote `fxmss_index_32`).
pub(crate) const LEAF_POSITION_SIZE_BYTES: usize = 9;

/// A context of at most 255 bytes (`shrincs_sign`, `shrincs_verify`; FIPS 205,
/// Algorithm 22, line 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Context<'input> {
    bytes: &'input [u8],
    length_byte: u8,
}

impl<'input> Context<'input> {
    /// The context, or `None` when it is longer than 255 bytes.
    pub(crate) fn new(bytes: &'input [u8]) -> Option<Context<'input>> {
        if bytes.len() > MAX_CONTEXT_SIZE_BYTES {
            return None;
        }
        #[expect(
            clippy::cast_possible_truncation,
            reason = "at most 255: checked just above"
        )]
        let length_byte = bytes.len() as u8;
        Some(Context { bytes, length_byte })
    }
}

/// The message as both paths hash it: `0x00 + len(ctx) + ctx + bound_root + message`,
/// where `bound_root` is the root of the other path (`sf_root` on the stateless path,
/// `sl_root` on the stateful one). Kept in parts: never copied.
#[derive(Debug, Clone, Copy)]
pub(crate) struct BoundMessage<'input> {
    header: [u8; 2],
    context: &'input [u8],
    bound_root: &'input HashValue,
    message: &'input [u8],
}

impl<'input> BoundMessage<'input> {
    pub(crate) fn new(
        context: Context<'input>,
        bound_root: &'input HashValue,
        message: &'input [u8],
    ) -> BoundMessage<'input> {
        BoundMessage {
            header: [PURE_SIGNATURE_DOMAIN_BYTE, context.length_byte],
            context: context.bytes,
            bound_root,
            message,
        }
    }

    /// The parts, in hashing order.
    pub(crate) fn parts(&self) -> [&[u8]; 4] {
        [&self.header, self.context, self.bound_root, self.message]
    }

    /// Hashes the parts, one after the other.
    fn absorb_into(&self, stream: &mut Sha256Stream, hashing: &mut HashEngine) {
        stream.update(hashing, &self.header);
        stream.update(hashing, self.context);
        stream.update(hashing, self.bound_root);
        stream.update(hashing, self.message);
    }
}

/// What both message digests hash before the message: the randomizer `R`, `pk_seed`,
/// and the root of the path that signs (`sl_root` or `sf_root`).
#[derive(Debug, Clone, Copy)]
pub(crate) struct DigestKey<'key> {
    pub(crate) randomizer: &'key HashValue,
    pub(crate) public_seed: &'key HashValue,
    pub(crate) root: &'key HashValue,
}

/// `R + pk_seed`: how the inner and the outer hash of both digests start.
fn stream_of_the_key(hashing: &mut HashEngine, key: &DigestKey<'_>) -> Sha256Stream {
    let mut stream = Sha256Stream::new();
    stream.update(hashing, key.randomizer);
    stream.update(hashing, key.public_seed);
    stream
}

/// `H_msg_sl(R, pk_seed, sl_root, M)`: the outer `sha256(R + pk_seed + inner +
/// zeros(4))` over the inner `sha256(R + pk_seed + sl_root + M)`.
pub(crate) fn stateless_message_digest(
    hashing: &mut HashEngine,
    key: &DigestKey<'_>,
    message: &BoundMessage<'_>,
) -> [u8; SHA256_DIGEST_SIZE_BYTES] {
    let mut inner_stream = stream_of_the_key(hashing, key);
    inner_stream.update(hashing, key.root);
    message.absorb_into(&mut inner_stream, hashing);
    let inner = inner_stream.finalize(hashing);
    let mut outer_stream = stream_of_the_key(hashing, key);
    outer_stream.update(hashing, &inner);
    outer_stream.update(hashing, &MGF1_FIRST_COUNTER);
    outer_stream.finalize(hashing)
}

/// `H_msg_sf(R, pk_seed, sf_root, leaf_height, leaf_index, M)`: `sha256(R + pk_seed +
/// sha256(R + pk_seed + sf_root + leaf + M) + leaf)`.
pub(crate) fn stateful_message_digest(
    hashing: &mut HashEngine,
    key: &DigestKey<'_>,
    leaf_position: &[u8; LEAF_POSITION_SIZE_BYTES],
    message: &BoundMessage<'_>,
) -> [u8; SHA256_DIGEST_SIZE_BYTES] {
    let mut inner_stream = stream_of_the_key(hashing, key);
    inner_stream.update(hashing, key.root);
    inner_stream.update(hashing, leaf_position);
    message.absorb_into(&mut inner_stream, hashing);
    let inner = inner_stream.finalize(hashing);
    let mut outer_stream = stream_of_the_key(hashing, key);
    outer_stream.update(hashing, &inner);
    outer_stream.update(hashing, leaf_position);
    outer_stream.finalize(hashing)
}

/// `PRF_msg_sl(sk_prf, opt_rand, M)`: `hmac_sha256(sk_prf, opt_rand + M)[:16]`, the
/// key padded with zeros.
pub(crate) fn stateless_randomizer(
    hashing: &mut HashEngine,
    message_seed: &HashValue,
    additional_randomness: &HashValue,
    message: &BoundMessage<'_>,
) -> HashValue {
    let mut key = [0; SHA256_BLOCK_SIZE_BYTES];
    for (slot, byte) in key.iter_mut().zip(message_seed) {
        *slot = *byte;
    }
    let [header, context, bound_root, user_message] = message.parts();
    let parts = [
        additional_randomness.as_slice(),
        header,
        context,
        bound_root,
        user_message,
    ];
    let tag = hmac_sha256(hashing, &key, &parts);
    wipe(&mut key);
    truncate_digest(&tag)
}

/// `PRF_msg_sf(sk_prf, pk_seed, leaf_height, leaf_index, M)`: `hmac_sha256(sk_prf +
/// replicate(0xFF, 48), pk_seed + leaf + M)[:16]`; the `0xFF` padding separates it from
/// the stateless path.
pub(crate) fn stateful_randomizer(
    hashing: &mut HashEngine,
    message_seed: &HashValue,
    public_seed: &HashValue,
    leaf_position: &[u8; LEAF_POSITION_SIZE_BYTES],
    message: &BoundMessage<'_>,
) -> HashValue {
    let mut key = [STATEFUL_KEY_PADDING_BYTE; SHA256_BLOCK_SIZE_BYTES];
    for (slot, byte) in key.iter_mut().zip(message_seed) {
        *slot = *byte;
    }
    let [header, context, bound_root, user_message] = message.parts();
    let parts = [
        public_seed.as_slice(),
        leaf_position,
        header,
        context,
        bound_root,
        user_message,
    ];
    let tag = hmac_sha256(hashing, &key, &parts);
    wipe(&mut key);
    truncate_digest(&tag)
}

/// The byte that pads `sk_prf` to a block in `PRF_msg_sf`.
const STATEFUL_KEY_PADDING_BYTE: u8 = 0xFF;

/// The encoded leaf position: `to_bytes(leaf_height, 1) + to_bytes(leaf_index, 8)`.
pub(crate) fn encode_leaf_position(
    leaf_height: u8,
    leaf_index: u32,
) -> [u8; LEAF_POSITION_SIZE_BYTES] {
    let mut position = [0; LEAF_POSITION_SIZE_BYTES];
    position[0] = leaf_height;
    position[1..LEAF_POSITION_SIZE_BYTES].copy_from_slice(&u64::from(leaf_index).to_be_bytes());
    position
}

/// What `slh_dsa_digest_message` takes from the stateless digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StatelessDigestFields {
    /// The first 17 bytes, for FORS.
    pub(crate) fors_digest: [u8; FORS_DIGEST_SIZE_BYTES],
    /// The bottom-layer XMSS tree, below `2**36`.
    pub(crate) tree_index: u64,
    /// The FORS key pair in that tree, below `2**9`.
    pub(crate) leaf_index: u32,
}

/// `slh_dsa_digest_message`, after `H_msg_sl`: splits the first 24 bytes of the digest.
#[expect(clippy::indexing_slicing, reason = "24 bytes of a digest that has 32")]
pub(crate) fn split_stateless_digest(
    digest: &[u8; SHA256_DIGEST_SIZE_BYTES],
) -> StatelessDigestFields {
    let leaf_index_offset = FORS_DIGEST_SIZE_BYTES + SPHX_DIGEST_TREE_INDEX_SIZE_BYTES;
    let mut fors_digest = [0; FORS_DIGEST_SIZE_BYTES];
    fors_digest.copy_from_slice(&digest[..FORS_DIGEST_SIZE_BYTES]);
    let tree_index = big_endian_value(&digest[FORS_DIGEST_SIZE_BYTES..leaf_index_offset]);
    let leaf_index = big_endian_value(&digest[leaf_index_offset..SPHX_DIGEST_PREFIX_SIZE_BYTES]);
    StatelessDigestFields {
        fors_digest,
        tree_index: tree_index % (1 << SPHX_TREE_INDEX_BITS),
        // Lossless: below `2**9`.
        leaf_index: (leaf_index % (1 << SPHX_XMSS_HEIGHT)) as u32,
    }
}

/// `from_bytes`: the big-endian value of at most 8 bytes.
#[expect(clippy::indexing_slicing, reason = "`position` stays below the length")]
fn big_endian_value(bytes: &[u8]) -> u64 {
    let mut value: u64 = 0;
    let mut position = 0;
    while position < bytes.len() {
        value = (value << 8) | u64::from(bytes[position]);
        position += 1;
    }
    value
}
