// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Decoding a SHRINCS signature into typed views, without copying (BIP 363,
//! `shrincs_verify`, `slh_dsa_verify`, `fxmss_pubkey_from_sig`).
//!
//! The indicator byte chooses the path: `FXMSS_HEIGHT` (255) means stateless; any lower
//! value is the height of the WOTS+C leaf of a stateful signature. Every length is
//! checked before any hash, and each refusal names its cause.

use std::fmt;

use crate::engine::HashValue;
use crate::params::{
    FORS_SIGNATURE_SIZE_BYTES, FXMSS_HEIGHT, FXMSS_INDEX_BITS, HASH_SIZE_BYTES,
    INDICATOR_SIZE_BYTES, LEAF_INDEX_OFFSET, RANDOMIZER_SIZE_BYTES,
    SHRINCS_SF_SIGNATURE_SIZE_MAX_BYTES, SHRINCS_SF_SIGNATURE_SIZE_MIN_BYTES,
    SHRINCS_SL_SIGNATURE_SIZE_BYTES, WOTS_C_CHAINS_SIZE_BYTES, WOTS_C_COUNTER_SIZE_BYTES,
    leaf_index_size_bytes,
};
use crate::signature_writer::{Signature, SignatureFields, SignatureWriter};
use crate::trees::{ForsSignature, FxmssLeaf};
use crate::wots::WotsCSignature;

/// Why a signature cannot be decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureDecodeError {
    /// The signature has no byte, so no indicator.
    Empty,
    /// The indicator says stateless, but the signature is not 5,777 bytes long.
    StatelessLength {
        /// The signature's length, indicator included.
        length_bytes: usize,
    },
    /// The indicator says stateful, but the signature is outside 548 to 4,615 bytes.
    StatefulLengthOutOfRange {
        /// The signature's length, indicator included.
        length_bytes: usize,
    },
    /// The leaf index does not fit the depth the indicator gives (`2**depth` or more).
    LeafIndexOutOfRange {
        /// `FXMSS_HEIGHT - indicator`.
        leaf_depth: u8,
        /// The decoded index.
        leaf_index: u32,
    },
    /// The FXMSS part is not a WOTS+C signature plus one node per level of depth.
    StatefulLengthMismatch {
        /// The signature's length, indicator included.
        length_bytes: usize,
        /// The length the indicator implies.
        expected_length_bytes: usize,
    },
}

impl fmt::Display for SignatureDecodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SignatureDecodeError::Empty => formatter.write_str("it is empty"),
            SignatureDecodeError::StatelessLength { length_bytes } => write!(
                formatter,
                "a stateless signature has {SHRINCS_SL_SIGNATURE_SIZE_BYTES} bytes, not \
                 {length_bytes}"
            ),
            SignatureDecodeError::StatefulLengthOutOfRange { length_bytes } => write!(
                formatter,
                "a stateful signature has {SHRINCS_SF_SIGNATURE_SIZE_MIN_BYTES} to \
                 {SHRINCS_SF_SIGNATURE_SIZE_MAX_BYTES} bytes, not {length_bytes}"
            ),
            SignatureDecodeError::LeafIndexOutOfRange {
                leaf_depth,
                leaf_index,
            } => write!(formatter, "no leaf {leaf_index} at the depth {leaf_depth}"),
            SignatureDecodeError::StatefulLengthMismatch {
                length_bytes,
                expected_length_bytes,
            } => write!(
                formatter,
                "its first byte asks for {expected_length_bytes} bytes, not {length_bytes}"
            ),
        }
    }
}

impl std::error::Error for SignatureDecodeError {}

/// A decoded signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignatureView<'signature> {
    Stateless(StatelessSignature<'signature>),
    Stateful(StatefulSignature<'signature>),
}

/// A stateless signature: an SLH-DSA signature after the indicator byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StatelessSignature<'signature> {
    pub(crate) randomizer: &'signature HashValue,
    pub(crate) fors_trees: ForsSignature<'signature>,
    /// `SPHX_XMSS_SIGNATURE_SIZE_BYTES` for each layer: a WOTS-TW signature, then its XMSS path.
    pub(crate) layers: &'signature [u8],
}

/// A stateful signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StatefulSignature<'signature> {
    pub(crate) leaf: FxmssLeaf,
    pub(crate) randomizer: &'signature HashValue,
    pub(crate) wots: WotsCSignature<'signature>,
    /// One hash value for each level.
    pub(crate) authentication_path: &'signature [u8],
}

/// Decodes a signature, checking every length against the indicator byte.
#[expect(
    clippy::indexing_slicing,
    reason = "a signature with a byte has a first one"
)]
pub(crate) fn decode_signature(
    signature_bytes: &[u8],
) -> Result<SignatureView<'_>, SignatureDecodeError> {
    if signature_bytes.is_empty() {
        return Err(SignatureDecodeError::Empty);
    }
    let indicator = signature_bytes[0];
    if indicator == FXMSS_HEIGHT {
        return decode_stateless(signature_bytes);
    }
    decode_stateful(indicator, signature_bytes)
}

/// The SLH-DSA part: exactly `SPHX_SIGNATURE_SIZE` bytes after the indicator.
#[expect(
    clippy::indexing_slicing,
    reason = "the length of a stateless signature is checked first"
)]
fn decode_stateless(signature_bytes: &[u8]) -> Result<SignatureView<'_>, SignatureDecodeError> {
    let wrong_length = SignatureDecodeError::StatelessLength {
        length_bytes: signature_bytes.len(),
    };
    if signature_bytes.len() != SHRINCS_SL_SIGNATURE_SIZE_BYTES {
        return Err(wrong_length);
    }
    let fors_offset = INDICATOR_SIZE_BYTES + RANDOMIZER_SIZE_BYTES;
    let layers_offset = fors_offset + FORS_SIGNATURE_SIZE_BYTES;
    let Ok(randomizer) =
        <&HashValue>::try_from(&signature_bytes[INDICATOR_SIZE_BYTES..fors_offset])
    else {
        return Err(wrong_length);
    };
    Ok(SignatureView::Stateless(StatelessSignature {
        randomizer,
        fors_trees: ForsSignature {
            bytes: &signature_bytes[fors_offset..layers_offset],
        },
        layers: &signature_bytes[layers_offset..SHRINCS_SL_SIGNATURE_SIZE_BYTES],
    }))
}

/// The stateful part: randomizer, leaf index, WOTS+C signature, authentication path,
/// checked in the order of `shrincs_verify`.
#[expect(
    clippy::indexing_slicing,
    reason = "548 bytes at least before the first slice, the exact length before the others"
)]
fn decode_stateful(
    leaf_height: u8,
    signature_bytes: &[u8],
) -> Result<SignatureView<'_>, SignatureDecodeError> {
    let length_bytes = signature_bytes.len();
    let is_too_short = length_bytes < SHRINCS_SF_SIGNATURE_SIZE_MIN_BYTES;
    let is_too_long = length_bytes > SHRINCS_SF_SIGNATURE_SIZE_MAX_BYTES;
    if is_too_short || is_too_long {
        return Err(SignatureDecodeError::StatefulLengthOutOfRange { length_bytes });
    }
    let leaf_depth = FXMSS_HEIGHT - leaf_height;
    let counter_offset = LEAF_INDEX_OFFSET + leaf_index_size_bytes(leaf_depth);
    let leaf_index = decode_leaf_index(&signature_bytes[LEAF_INDEX_OFFSET..counter_offset]);
    if !index_fits_depth(leaf_index, leaf_depth) {
        return Err(SignatureDecodeError::LeafIndexOutOfRange {
            leaf_depth,
            leaf_index,
        });
    }
    let chains_offset = counter_offset + WOTS_C_COUNTER_SIZE_BYTES;
    let path_offset = chains_offset + WOTS_C_CHAINS_SIZE_BYTES;
    let expected_length_bytes = path_offset + usize::from(leaf_depth) * HASH_SIZE_BYTES;
    let mismatch = SignatureDecodeError::StatefulLengthMismatch {
        length_bytes,
        expected_length_bytes,
    };
    if length_bytes != expected_length_bytes {
        return Err(mismatch);
    }
    let randomizer_bytes = &signature_bytes[INDICATOR_SIZE_BYTES..LEAF_INDEX_OFFSET];
    let Ok(randomizer) = <&HashValue>::try_from(randomizer_bytes) else {
        return Err(mismatch);
    };
    let chains_bytes = &signature_bytes[chains_offset..path_offset];
    let Ok(chain_values) = <&[u8; WOTS_C_CHAINS_SIZE_BYTES]>::try_from(chains_bytes) else {
        return Err(mismatch);
    };
    let counter = u16::from_be_bytes([
        signature_bytes[counter_offset],
        signature_bytes[counter_offset + 1],
    ]);
    Ok(SignatureView::Stateful(StatefulSignature {
        leaf: FxmssLeaf {
            height: leaf_height,
            index: leaf_index,
        },
        randomizer,
        wots: WotsCSignature {
            counter,
            chain_values,
        },
        authentication_path: &signature_bytes[path_offset..length_bytes],
    }))
}

/// The bytes of a stateful signature, as [`decode_stateful`] reads them: indicator, randomizer, leaf
/// index, WOTS+C signature, authentication path.
pub(crate) fn encode_stateful(signature: &StatefulSignature<'_>) -> Signature {
    let mut writer = SignatureWriter::new();
    writer.write(&[signature.leaf.height]);
    writer.write(signature.randomizer);
    write_leaf_index(&mut writer, signature.leaf);
    writer.write(&signature.wots.counter.to_be_bytes());
    writer.write(signature.wots.chain_values);
    writer.write(signature.authentication_path);
    writer.finish()
}

/// Writes a leaf index, big-endian, on the bytes its depth gives. The encoding of the index is this
/// function and the next one, on the width of `params.rs`.
fn write_leaf_index(writer: &mut SignatureWriter, leaf: FxmssLeaf) {
    let index_bytes = leaf.index.to_be_bytes();
    let index_size_bytes = leaf_index_size_bytes(FXMSS_HEIGHT - leaf.height);
    let (_, encoded_index) = index_bytes.split_at(index_bytes.len() - index_size_bytes);
    writer.write(encoded_index);
}

/// The big-endian leaf index.
#[expect(clippy::indexing_slicing, reason = "`position` stays below the length")]
fn decode_leaf_index(index_bytes: &[u8]) -> u32 {
    let mut leaf_index: u32 = 0;
    let mut position = 0;
    while position < index_bytes.len() {
        leaf_index = (leaf_index << 8) | u32::from(index_bytes[position]);
        position += 1;
    }
    leaf_index
}

/// Whether a layer at `leaf_depth` has a leaf of this index. At the index width or deeper, every
/// encoded index fits.
fn index_fits_depth(leaf_index: u32, leaf_depth: u8) -> bool {
    let depth_bits = u32::from(leaf_depth);
    if depth_bits >= FXMSS_INDEX_BITS {
        return true;
    }
    leaf_index < (1 << depth_bits)
}
