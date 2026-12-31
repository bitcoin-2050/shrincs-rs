// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The parameters of BIP 363 and the constants derived from them.
//!
//! Section names refer to `SHRINCS/shrincs-bip@dfc4508 SHRINCS.md` (version 0.2.0):
//! "Stateful Parameters", "Stateless Parameters" and "Derived Constants". Each derived
//! constant is computed here with the formula of the BIP, and a compile-time assertion
//! checks it against the value the BIP prints, so that a typo in a formula or in a value
//! cannot go unnoticed. The constants that the proved functions read are written the other
//! way round, as the value the BIP prints with the formula in the assertion: their
//! translation to Lean is then a number, not a computation to run.

/// `ceildiv(a, b)` of the BIP ("Utilities"): the quotient rounded up.
const fn ceildiv(dividend: usize, divisor: usize) -> usize {
    dividend.div_ceil(divisor)
}

/// Bytes of every tweakable-hash and pseudorandom-function output: `n` of FIPS 205,
/// "Stateless Parameters" (16, NIST security category 1).
pub const HASH_SIZE_BYTES: usize = 16;
/// Bytes of a SHA-256 digest (FIPS 180-4, section 1).
pub const SHA256_DIGEST_SIZE_BYTES: usize = 32;
/// Bytes of a SHA-256 block (FIPS 180-4, section 1).
pub const SHA256_BLOCK_SIZE_BYTES: usize = 64;
/// Bytes of an address, `ADRS` ("ADRS"): the 22-byte compressed form of FIPS 205.
pub const ADDRESS_SIZE_BYTES: usize = 22;

// ---- Stateful parameters ("Stateful Parameters").

/// `WOTS_C_CHAIN_BITS`: bits encoded by each WOTS+C chain.
pub const WOTS_C_CHAIN_BITS: u32 = 4;
/// `WOTS_C_CHAIN_COUNT`: chains of a WOTS+C key.
pub const WOTS_C_CHAIN_COUNT: usize = 32;
/// `FXMSS_HEIGHT`: the height of the FXMSS root, and the indicator byte of a stateless
/// signature.
pub const FXMSS_HEIGHT: u8 = 255;
/// `BXMSS_MAX_DEPTH`: the deepest balanced FXMSS tree.
pub const BXMSS_MAX_DEPTH: u8 = 32;
/// `FXMSS_INDEX_BITS`: the widest FXMSS node index.
pub const FXMSS_INDEX_BITS: u32 = 32;

// ---- Stateless parameters ("Stateless Parameters"; FIPS 205 names in parentheses).

/// `WOTS_TW_CHAIN_BITS` (FIPS 205 `lg_w`): bits encoded by each WOTS-TW chain.
pub const WOTS_TW_CHAIN_BITS: u32 = 4;
/// `SPHX_LAYER_COUNT` (FIPS 205 `d`): XMSS layers of the hypertree.
pub const SPHX_LAYER_COUNT: u8 = 5;
/// `SPHX_XMSS_HEIGHT` (FIPS 205 `h'`): height of each XMSS tree.
pub const SPHX_XMSS_HEIGHT: u32 = 9;
/// `SPHX_FORS_HEIGHT` (FIPS 205 `a`): height of each FORS tree.
pub const SPHX_FORS_HEIGHT: u32 = 13;
/// `SPHX_FORS_COUNT` (FIPS 205 `k`): FORS trees of a FORS key.
pub const SPHX_FORS_COUNT: usize = 10;

// ---- Derived stateful constants ("Derived Constants", "Stateful Constants").

/// The last index of a WOTS+C chain, `2**WOTS_C_CHAIN_BITS - 1`.
pub const WOTS_C_CHAIN_LAST_INDEX: u8 = 15;
const _: () = assert!(WOTS_C_CHAIN_LAST_INDEX == (1 << WOTS_C_CHAIN_BITS) - 1);
/// `WOTS_C_CHAINS_SIZE`: bytes of the concatenated chain values of a WOTS+C key.
pub const WOTS_C_CHAINS_SIZE_BYTES: usize = WOTS_C_CHAIN_COUNT * HASH_SIZE_BYTES;
/// `WOTS_C_CONSTANT_SUM`: the sum every WOTS+C index set must reach.
pub const WOTS_C_CONSTANT_SUM: u32 = 240;
const _: () = assert!(WOTS_C_CONSTANT_SUM == wots_c_constant_sum());
/// Bytes of the grinding counter at the start of a WOTS+C signature.
pub const WOTS_C_COUNTER_SIZE_BYTES: usize = 2;
/// Bytes of a WOTS+C signature: the counter, then the chain values (`wots_c_sign`).
pub const WOTS_C_SIGNATURE_SIZE_BYTES: usize = WOTS_C_COUNTER_SIZE_BYTES + WOTS_C_CHAINS_SIZE_BYTES;
/// `FXMSS_SIGNATURE_SIZE_MIN`: a WOTS+C signature and one authentication node.
pub const FXMSS_SIGNATURE_SIZE_MIN_BYTES: usize = WOTS_C_SIGNATURE_SIZE_BYTES + HASH_SIZE_BYTES;
/// `FXMSS_SIGNATURE_SIZE_MAX`: a WOTS+C signature and `FXMSS_HEIGHT` nodes.
pub const FXMSS_SIGNATURE_SIZE_MAX_BYTES: usize =
    WOTS_C_SIGNATURE_SIZE_BYTES + HASH_SIZE_BYTES * FXMSS_HEIGHT as usize;
/// Bytes of the indicator byte that opens every SHRINCS signature.
pub const INDICATOR_SIZE_BYTES: usize = 1;
/// Bytes of the randomizer `R` of both paths.
pub const RANDOMIZER_SIZE_BYTES: usize = HASH_SIZE_BYTES;
/// Bytes of the leaf index in a stateful signature, `ceildiv(min(leaf_depth, FXMSS_INDEX_BITS), 8)`:
/// 1 to 4. The writer, the reader and the sizes below all take the width from here.
#[must_use]
pub const fn leaf_index_size_bytes(leaf_depth: u8) -> usize {
    if leaf_depth as u32 >= FXMSS_INDEX_BITS {
        return ceildiv(FXMSS_INDEX_BITS as usize, 8);
    }
    ceildiv(leaf_depth as usize, 8)
}
/// Where the leaf index of a stateful signature starts: after the indicator and the randomizer.
pub(crate) const LEAF_INDEX_OFFSET: usize = INDICATOR_SIZE_BYTES + RANDOMIZER_SIZE_BYTES;
/// The widest encoded FXMSS leaf index, that of the deepest leaf.
pub const MAX_LEAF_INDEX_SIZE_BYTES: usize = leaf_index_size_bytes(FXMSS_HEIGHT);
/// `SHRINCS_SF_SIGNATURE_SIZE_MIN`: indicator, randomizer, the index of a leaf at depth 1, FXMSS part.
pub const SHRINCS_SF_SIGNATURE_SIZE_MIN_BYTES: usize = INDICATOR_SIZE_BYTES
    + RANDOMIZER_SIZE_BYTES
    + leaf_index_size_bytes(1)
    + FXMSS_SIGNATURE_SIZE_MIN_BYTES;
/// `SHRINCS_SF_SIGNATURE_SIZE_MAX`: indicator, randomizer, widest index, FXMSS part.
pub const SHRINCS_SF_SIGNATURE_SIZE_MAX_BYTES: usize = INDICATOR_SIZE_BYTES
    + RANDOMIZER_SIZE_BYTES
    + MAX_LEAF_INDEX_SIZE_BYTES
    + FXMSS_SIGNATURE_SIZE_MAX_BYTES;

// ---- Derived stateless constants ("Derived Constants", "Stateless Constants").

/// The last index of a WOTS-TW chain, `2**WOTS_TW_CHAIN_BITS - 1`.
pub const WOTS_TW_CHAIN_LAST_INDEX: u8 = 15;
const _: () = assert!(WOTS_TW_CHAIN_LAST_INDEX == (1 << WOTS_TW_CHAIN_BITS) - 1);
/// `WOTS_TW_CHAIN_COUNT1` (FIPS 205 `len1`): message chains, `ceildiv(128, WOTS_TW_CHAIN_BITS)`.
pub const WOTS_TW_CHAIN_COUNT1: usize = 32;
const _: () = assert!(WOTS_TW_CHAIN_COUNT1 == ceildiv(128, WOTS_TW_CHAIN_BITS as usize));
/// `WOTS_TW_CHECKSUM_MAX` (FIPS 205 `max_checksum`): the largest checksum,
/// `WOTS_TW_CHAIN_COUNT1 * WOTS_TW_CHAIN_LAST_INDEX`.
pub const WOTS_TW_CHECKSUM_MAX: u32 = 480;
#[expect(
    clippy::cast_possible_truncation,
    reason = "evaluated at compile time on the BIP's constant chain count (32)"
)]
const _: () =
    assert!(WOTS_TW_CHECKSUM_MAX == WOTS_TW_CHAIN_COUNT1 as u32 * WOTS_TW_CHAIN_LAST_INDEX as u32);
/// `WOTS_TW_CHAIN_COUNT2` (FIPS 205 `len2`): checksum chains, the bits of the largest checksum
/// divided by `WOTS_TW_CHAIN_BITS`, rounded up (FIPS 205, Algorithm 1).
pub const WOTS_TW_CHAIN_COUNT2: usize = 3;
const _: () = assert!(
    WOTS_TW_CHAIN_COUNT2
        == ceildiv(
            bit_length(WOTS_TW_CHECKSUM_MAX) as usize,
            WOTS_TW_CHAIN_BITS as usize
        )
);
/// `WOTS_TW_CHAIN_COUNT` (FIPS 205 `len`): chains of a WOTS-TW key.
pub const WOTS_TW_CHAIN_COUNT: usize = 35;
const _: () = assert!(WOTS_TW_CHAIN_COUNT == WOTS_TW_CHAIN_COUNT1 + WOTS_TW_CHAIN_COUNT2);
/// `WOTS_TW_CHAINS_SIZE`: bytes of a WOTS-TW signature.
pub const WOTS_TW_CHAINS_SIZE_BYTES: usize = WOTS_TW_CHAIN_COUNT * HASH_SIZE_BYTES;
/// `SPHX_XMSS_SIGNATURE_SIZE`: a WOTS-TW signature and the authentication path.
pub const SPHX_XMSS_SIGNATURE_SIZE_BYTES: usize =
    WOTS_TW_CHAINS_SIZE_BYTES + HASH_SIZE_BYTES * SPHX_XMSS_HEIGHT as usize;
/// `HYPERTREE_SIGNATURE_SIZE`: one XMSS signature per layer.
pub const HYPERTREE_SIGNATURE_SIZE_BYTES: usize =
    SPHX_LAYER_COUNT as usize * SPHX_XMSS_SIGNATURE_SIZE_BYTES;
/// `FORS_DIGEST_SIZE`: bytes selecting one leaf in each FORS tree.
pub const FORS_DIGEST_SIZE_BYTES: usize = ceildiv(SPHX_FORS_COUNT * SPHX_FORS_HEIGHT as usize, 8);
/// Bytes of one FORS tree's part of a FORS signature: the preimage and the path.
pub const FORS_TREE_SIGNATURE_SIZE_BYTES: usize = HASH_SIZE_BYTES * (SPHX_FORS_HEIGHT as usize + 1);
/// Bytes of the roots of the FORS trees, which `T_k` compresses into the public key.
pub(crate) const FORS_ROOTS_SIZE_BYTES: usize = HASH_SIZE_BYTES * SPHX_FORS_COUNT;
/// `FORS_SIGNATURE_SIZE`: one part per FORS tree.
pub const FORS_SIGNATURE_SIZE_BYTES: usize = SPHX_FORS_COUNT * FORS_TREE_SIGNATURE_SIZE_BYTES;
/// `SPHX_SIGNATURE_SIZE`: randomizer, FORS signature, hypertree signature.
pub const SPHX_SIGNATURE_SIZE_BYTES: usize =
    RANDOMIZER_SIZE_BYTES + FORS_SIGNATURE_SIZE_BYTES + HYPERTREE_SIGNATURE_SIZE_BYTES;
/// `SHRINCS_SL_SIGNATURE_SIZE`: the indicator byte and an SLH-DSA signature.
pub const SHRINCS_SL_SIGNATURE_SIZE_BYTES: usize = INDICATOR_SIZE_BYTES + SPHX_SIGNATURE_SIZE_BYTES;
/// `SPHX_TREE_INDEX_BITS`: bits of a bottom-layer XMSS tree index.
pub const SPHX_TREE_INDEX_BITS: u32 = SPHX_XMSS_HEIGHT * (SPHX_LAYER_COUNT as u32 - 1);
/// `SPHX_DIGEST_TREE_INDEX_SIZE`: digest bytes read for the tree index.
pub const SPHX_DIGEST_TREE_INDEX_SIZE_BYTES: usize = ceildiv(SPHX_TREE_INDEX_BITS as usize, 8);
/// `SPHX_DIGEST_LEAF_INDEX_SIZE`: digest bytes read for the leaf index.
pub const SPHX_DIGEST_LEAF_INDEX_SIZE_BYTES: usize = ceildiv(SPHX_XMSS_HEIGHT as usize, 8);
/// `SPHX_DIGEST_PREFIX_SIZE` (FIPS 205 `m`): digest bytes read in all.
pub const SPHX_DIGEST_PREFIX_SIZE_BYTES: usize =
    FORS_DIGEST_SIZE_BYTES + SPHX_DIGEST_TREE_INDEX_SIZE_BYTES + SPHX_DIGEST_LEAF_INDEX_SIZE_BYTES;

// ---- Keys, contexts and messages ("SHRINCS Keys", "Contexts", "Maximum Message Length").

/// Bytes of a public key: `pk_seed + sl_root + sf_root`.
pub const PUBLIC_KEY_SIZE_BYTES: usize = 3 * HASH_SIZE_BYTES;
/// Bytes of a secret key: `sk_seed + sk_prf + pk_seed + sl_root + sf_structure + sf_root`.
pub const SECRET_KEY_SIZE_BYTES: usize = 5 * HASH_SIZE_BYTES + 2;
/// Bytes of the key-generation seed: `sk_seed + sk_prf + pk_seed`.
pub const SEED_SIZE_BYTES: usize = 3 * HASH_SIZE_BYTES;
/// The longest context, in bytes (`shrincs_sign`, `shrincs_verify`).
pub const MAX_CONTEXT_SIZE_BYTES: usize = 255;
/// The longest message, `2**61 - 384` bytes ("Maximum Message Length").
pub const MAX_MESSAGE_SIZE_BYTES: u64 = (1 << 61) - 384;

/// Whether a message of this length can be neither signed nor verified. It is asked of the length alone: no machine has
/// a message to show at this limit.
pub(crate) fn is_message_too_long(length_bytes: u64) -> bool {
    length_bytes > MAX_MESSAGE_SIZE_BYTES
}

/// The number of bits needed to write `value` (0 for 0).
const fn bit_length(value: u32) -> u32 {
    match value.checked_ilog2() {
        Some(highest_bit) => highest_bit + 1,
        None => 0,
    }
}

/// The formula of `WOTS_C_CONSTANT_SUM` ("WOTS+C"), in exact integer arithmetic:
/// `ceildiv((COUNT - 1) * (2**BITS - 1) + 2**BITS - 2**(BITS * COUNT - 128), 2)`.
#[expect(
    clippy::cast_possible_truncation,
    reason = "evaluated at compile time on the BIP's constant chain count (32)"
)]
const fn wots_c_constant_sum() -> u32 {
    let chain_values = 1_u32 << WOTS_C_CHAIN_BITS;
    let padding_bits = WOTS_C_CHAIN_BITS * WOTS_C_CHAIN_COUNT as u32 - 128;
    let numerator = (WOTS_C_CHAIN_COUNT as u32 - 1) * (chain_values - 1) + chain_values
        - (1_u32 << padding_bits);
    numerator.div_ceil(2)
}

// The values the BIP prints next to each formula ("Derived Constants").
const _: () = assert!(WOTS_C_CHAINS_SIZE_BYTES == 512);
const _: () = assert!(WOTS_C_CONSTANT_SUM == 240);
const _: () = assert!(FXMSS_SIGNATURE_SIZE_MIN_BYTES == 530);
const _: () = assert!(FXMSS_SIGNATURE_SIZE_MAX_BYTES == 4594);
const _: () = assert!(SHRINCS_SF_SIGNATURE_SIZE_MIN_BYTES == 548);
const _: () = assert!(SHRINCS_SF_SIGNATURE_SIZE_MAX_BYTES == 4615);
const _: () = assert!(WOTS_TW_CHAIN_COUNT1 == 32);
const _: () = assert!(WOTS_TW_CHECKSUM_MAX == 480);
const _: () = assert!(WOTS_TW_CHAIN_COUNT2 == 3);
const _: () = assert!(WOTS_TW_CHAIN_COUNT == 35);
const _: () = assert!(WOTS_TW_CHAINS_SIZE_BYTES == 560);
const _: () = assert!(SPHX_XMSS_SIGNATURE_SIZE_BYTES == 704);
const _: () = assert!(HYPERTREE_SIGNATURE_SIZE_BYTES == 3520);
const _: () = assert!(FORS_DIGEST_SIZE_BYTES == 17);
const _: () = assert!(FORS_SIGNATURE_SIZE_BYTES == 2240);
const _: () = assert!(SPHX_SIGNATURE_SIZE_BYTES == 5776);
const _: () = assert!(SHRINCS_SL_SIGNATURE_SIZE_BYTES == 5777);
const _: () = assert!(SPHX_TREE_INDEX_BITS == 36);
const _: () = assert!(SPHX_DIGEST_TREE_INDEX_SIZE_BYTES == 5);
const _: () = assert!(SPHX_DIGEST_LEAF_INDEX_SIZE_BYTES == 2);
const _: () = assert!(SPHX_DIGEST_PREFIX_SIZE_BYTES == 24);
const _: () = assert!(SECRET_KEY_SIZE_BYTES == 82);
// The two signature shapes stay distinguishable by length ("Stateful Constants").
const _: () = assert!(SHRINCS_SF_SIGNATURE_SIZE_MAX_BYTES < SHRINCS_SL_SIGNATURE_SIZE_BYTES);
// The SLH-DSA digest prefix fits in one SHA-256 output (`H_msg_sl`, footnote on MGF1).
const _: () = assert!(SPHX_DIGEST_PREFIX_SIZE_BYTES <= SHA256_DIGEST_SIZE_BYTES);
