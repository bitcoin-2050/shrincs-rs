// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The message digests of the two paths (BIP 363, "Message Digest Functions"), and how
//! each path binds the message to the other half of the key and to the context.

use crate::earlier_forms::engine::{HashEngine, HashValue, truncate_digest};
use crate::earlier_forms::sha256_stream::hmac_sha256;
use crate::earlier_forms::sha256_stream::sha256_of_parts;
use crate::params::{
    FORS_DIGEST_SIZE_BYTES, SHA256_BLOCK_SIZE_BYTES, SHA256_DIGEST_SIZE_BYTES,
    SPHX_DIGEST_LEAF_INDEX_SIZE_BYTES, SPHX_DIGEST_TREE_INDEX_SIZE_BYTES, SPHX_TREE_INDEX_BITS,
    SPHX_XMSS_HEIGHT,
};
use crate::secret::wipe;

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
        let length_byte = u8::try_from(bytes.len()).ok()?;
        Some(Context { bytes, length_byte })
    }
}

/// The message as both paths hash it: `0x00 + len(ctx) + ctx + bound_root + message`,
/// where `bound_root` is the root of the other path (`sf_root` on the stateless path,
/// `sl_root` on the stateful one). Kept in parts: never copied.
#[derive(Debug, Clone, Copy)]
pub(crate) struct BoundMessage<'input> {
    prefix: [u8; 2],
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
            prefix: [PURE_SIGNATURE_DOMAIN_BYTE, context.length_byte],
            context: context.bytes,
            bound_root,
            message,
        }
    }

    /// The parts, in hashing order.
    pub(crate) fn parts(&self) -> [&[u8]; 4] {
        [&self.prefix, self.context, self.bound_root, self.message]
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

/// `H_msg_sl(R, pk_seed, sl_root, M)`: the outer `sha256(R + pk_seed + inner +
/// zeros(4))` over the inner `sha256(R + pk_seed + sl_root + M)`.
pub(crate) fn stateless_message_digest(
    hashing: &mut HashEngine,
    key: &DigestKey<'_>,
    message: &BoundMessage<'_>,
) -> [u8; SHA256_DIGEST_SIZE_BYTES] {
    let [prefix, context, bound_root, user_message] = message.parts();
    let inner = sha256_of_parts(
        hashing,
        &[
            key.randomizer,
            key.public_seed,
            key.root,
            prefix,
            context,
            bound_root,
            user_message,
        ],
    );
    sha256_of_parts(
        hashing,
        &[key.randomizer, key.public_seed, &inner, &MGF1_FIRST_COUNTER],
    )
}

/// `H_msg_sf(R, pk_seed, sf_root, leaf_height, leaf_index, M)`: `sha256(R + pk_seed +
/// sha256(R + pk_seed + sf_root + leaf + M) + leaf)`.
pub(crate) fn stateful_message_digest(
    hashing: &mut HashEngine,
    key: &DigestKey<'_>,
    leaf_position: &[u8; LEAF_POSITION_SIZE_BYTES],
    message: &BoundMessage<'_>,
) -> [u8; SHA256_DIGEST_SIZE_BYTES] {
    let [prefix, context, bound_root, user_message] = message.parts();
    let inner = sha256_of_parts(
        hashing,
        &[
            key.randomizer,
            key.public_seed,
            key.root,
            leaf_position,
            prefix,
            context,
            bound_root,
            user_message,
        ],
    );
    sha256_of_parts(
        hashing,
        &[key.randomizer, key.public_seed, &inner, leaf_position],
    )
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
    let [prefix, context, bound_root, user_message] = message.parts();
    let parts = [
        additional_randomness.as_slice(),
        prefix,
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
    let [prefix, context, bound_root, user_message] = message.parts();
    let parts = [
        public_seed.as_slice(),
        leaf_position,
        prefix,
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
    let fields = [leaf_height]
        .into_iter()
        .chain(u64::from(leaf_index).to_be_bytes());
    for (slot, byte) in position.iter_mut().zip(fields) {
        *slot = byte;
    }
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
pub(crate) fn split_stateless_digest(
    digest: &[u8; SHA256_DIGEST_SIZE_BYTES],
) -> StatelessDigestFields {
    let mut fields = digest.iter().copied();
    let mut fors_digest = [0; FORS_DIGEST_SIZE_BYTES];
    for (slot, byte) in fors_digest.iter_mut().zip(&mut fields) {
        *slot = byte;
    }
    let tree_index_bytes = (&mut fields).take(SPHX_DIGEST_TREE_INDEX_SIZE_BYTES);
    let tree_index = big_endian_value(tree_index_bytes) % (1 << SPHX_TREE_INDEX_BITS);
    let leaf_index_bytes = fields.take(SPHX_DIGEST_LEAF_INDEX_SIZE_BYTES);
    let leaf_index_value = big_endian_value(leaf_index_bytes) % (1 << SPHX_XMSS_HEIGHT);
    StatelessDigestFields {
        fors_digest,
        tree_index,
        // Lossless: below `2**9`.
        leaf_index: leaf_index_value as u32,
    }
}

/// `from_bytes`: the big-endian value of at most 8 bytes.
fn big_endian_value(bytes: impl Iterator<Item = u8>) -> u64 {
    let mut value: u64 = 0;
    for byte in bytes {
        value = (value << 8) | u64::from(byte);
    }
    value
}
