// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! `shrincs_verify` (BIP 363, "SHRINCS Algorithms"): checks a stateful or a stateless
//! signature against a 48-byte public key.
//!
//! Verification touches no secret: its timing may depend on its inputs.

use std::fmt;

use crate::address::AddressPrefix;
use crate::engine::{HashEngine, HashValue, Sha256Engine};
use crate::hash_values::{hash_value_at, hash_values};
use crate::message_digest::{
    BoundMessage, Context, DigestKey, encode_leaf_position, split_stateless_digest,
    stateful_message_digest, stateless_message_digest,
};
use crate::params::{
    HASH_SIZE_BYTES, MAX_CONTEXT_SIZE_BYTES, PUBLIC_KEY_SIZE_BYTES, SHA256_DIGEST_SIZE_BYTES,
    SPHX_LAYER_COUNT, SPHX_XMSS_HEIGHT, SPHX_XMSS_SIGNATURE_SIZE_BYTES, WOTS_TW_CHAINS_SIZE_BYTES,
    is_message_too_long,
};
use crate::signature::{
    SignatureDecodeError, SignatureView, StatefulSignature, StatelessSignature, decode_signature,
};
use crate::trees::{fors_public_key_from_signature, fxmss_root_from_leaf, xmss_root_from_leaf};
use crate::tweakable::TweakableHash;
use crate::wots::{
    CounterRejected, WotsTwKeyPair, wots_c_public_key_from_signature,
    wots_tw_public_key_from_signature,
};

/// A SHRINCS public key: `pk_seed + sl_root + sf_root` ("SHRINCS Keys").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicKey {
    public_seed: HashValue,
    stateless_root: HashValue,
    stateful_root: HashValue,
}

impl PublicKey {
    /// Reads the 48 bytes of a public key.
    ///
    /// # Errors
    ///
    /// [`VerifyError::PublicKeyLength`] when `bytes` is not 48 bytes long.
    pub fn from_bytes(bytes: &[u8]) -> Result<PublicKey, VerifyError> {
        if bytes.len() != PUBLIC_KEY_SIZE_BYTES {
            return Err(VerifyError::PublicKeyLength {
                length_bytes: bytes.len(),
            });
        }
        Ok(PublicKey {
            public_seed: hash_value_at(bytes, 0),
            stateless_root: hash_value_at(bytes, HASH_SIZE_BYTES),
            stateful_root: hash_value_at(bytes, 2 * HASH_SIZE_BYTES),
        })
    }

    pub(crate) fn from_parts(
        public_seed: HashValue,
        stateless_root: HashValue,
        stateful_root: HashValue,
    ) -> PublicKey {
        PublicKey {
            public_seed,
            stateless_root,
            stateful_root,
        }
    }

    /// The 48 bytes of the key.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_SIZE_BYTES] {
        let mut bytes = [0; PUBLIC_KEY_SIZE_BYTES];
        let parts = [self.public_seed, self.stateless_root, self.stateful_root];
        for (slot, byte) in bytes.iter_mut().zip(parts.as_flattened()) {
            *slot = *byte;
        }
        bytes
    }
}

/// Why a signature is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError {
    /// The message is longer than `2**61 - 384` bytes.
    MessageTooLong {
        /// The message's length.
        length_bytes: u64,
    },
    /// The context is longer than 255 bytes.
    ContextTooLong {
        /// The context's length.
        length_bytes: usize,
    },
    /// The public key is not 48 bytes long.
    PublicKeyLength {
        /// The key's length.
        length_bytes: usize,
    },
    /// The signature's layout does not match its indicator byte.
    Malformed(SignatureDecodeError),
    /// The grinding counter of the WOTS+C signature does not map the digest to the
    /// constant sum.
    WotsCCounterRejected {
        /// The counter the signature carries.
        counter: u16,
    },
    /// The stateful signature leads to another root than the key's `sf_root`.
    StatefulRootMismatch,
    /// The stateless signature leads to another root than the key's `sl_root`.
    StatelessRootMismatch,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what_is_refused = match self {
            VerifyError::PublicKeyLength { .. } => "this is no SHRINCS public key: ",
            _ => "SHRINCS signature refused: ",
        };
        formatter.write_str(what_is_refused)?;
        match self {
            VerifyError::MessageTooLong { length_bytes } => {
                write!(formatter, "a message of {length_bytes} bytes is too long")
            }
            VerifyError::ContextTooLong { length_bytes } => write!(
                formatter,
                "a context has {MAX_CONTEXT_SIZE_BYTES} bytes at most, not {length_bytes}"
            ),
            VerifyError::PublicKeyLength { length_bytes } => write!(
                formatter,
                "one has {PUBLIC_KEY_SIZE_BYTES} bytes, not {length_bytes}"
            ),
            VerifyError::Malformed(cause) => write!(formatter, "{cause}"),
            VerifyError::WotsCCounterRejected { counter } => write!(
                formatter,
                "the grinding counter {counter} does not give the constant sum"
            ),
            VerifyError::StatefulRootMismatch => {
                formatter.write_str("it does not lead to the stateful root of the key")
            }
            VerifyError::StatelessRootMismatch => {
                formatter.write_str("it does not lead to the stateless root of the key")
            }
        }
    }
}

impl std::error::Error for VerifyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            VerifyError::Malformed(cause) => Some(cause),
            VerifyError::MessageTooLong { .. }
            | VerifyError::ContextTooLong { .. }
            | VerifyError::PublicKeyLength { .. }
            | VerifyError::WotsCCounterRejected { .. }
            | VerifyError::StatefulRootMismatch
            | VerifyError::StatelessRootMismatch => None,
        }
    }
}

/// Which path an accepted signature took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureKind {
    /// FXMSS, with the WOTS+C leaf at this height.
    Stateful {
        /// `FXMSS_HEIGHT` minus the leaf's depth.
        leaf_height: u8,
    },
    /// SLH-DSA.
    Stateless,
}

/// An accepted signature, and what checking it cost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verified {
    /// The path the signature took.
    pub kind: SignatureKind,
    /// SHA-256 compressions run, the absorption of `pk_seed` included: the BIP's
    /// "Verify Cost" counts it as cached, so this is one more than its count.
    pub compressions: u64,
}

/// `shrincs_verify` with the fastest engine of this build and processor.
///
/// # Errors
///
/// The [`VerifyError`] that says why the signature is refused.
pub fn verify(
    message: &[u8],
    signature: &[u8],
    context: &[u8],
    public_key: &[u8],
) -> Result<Verified, VerifyError> {
    verify_with_engine(
        Sha256Engine::fastest(),
        message,
        signature,
        context,
        public_key,
    )
}

/// `shrincs_verify` with a chosen SHA-256 engine.
///
/// # Errors
///
/// The [`VerifyError`] that says why the signature is refused.
pub fn verify_with_engine(
    sha256_engine: Sha256Engine,
    message: &[u8],
    signature_bytes: &[u8],
    context: &[u8],
    public_key: &[u8],
) -> Result<Verified, VerifyError> {
    // Lossless: no slice is longer than `u64::MAX` bytes on a supported target.
    let message_length_bytes = message.len() as u64;
    if is_message_too_long(message_length_bytes) {
        return Err(VerifyError::MessageTooLong {
            length_bytes: message_length_bytes,
        });
    }
    let Some(checked_context) = Context::new(context) else {
        return Err(VerifyError::ContextTooLong {
            length_bytes: context.len(),
        });
    };
    #[expect(
        clippy::question_mark,
        reason = "the machine-checked proofs read no `?`"
    )]
    let public_key = match PublicKey::from_bytes(public_key) {
        Ok(public_key) => public_key,
        Err(refusal) => return Err(refusal),
    };
    let decoded = match decode_signature(signature_bytes) {
        Ok(decoded) => decoded,
        Err(cause) => return Err(VerifyError::Malformed(cause)),
    };
    let mut hashes = TweakableHash::new(HashEngine::new(sha256_engine), &public_key.public_seed);
    match decoded {
        SignatureView::Stateless(stateless) => {
            let bound = BoundMessage::new(checked_context, &public_key.stateful_root, message);
            let refusal = verify_stateless(&mut hashes, &stateless, &bound, &public_key);
            verdict(SignatureKind::Stateless, refusal, &hashes)
        }
        SignatureView::Stateful(stateful) => {
            let bound = BoundMessage::new(checked_context, &public_key.stateless_root, message);
            let refusal = verify_stateful(&mut hashes, &stateful, &bound, &public_key);
            let kind = SignatureKind::Stateful {
                leaf_height: stateful.leaf.height,
            };
            verdict(kind, refusal, &hashes)
        }
    }
}

/// The answer: why the signature is refused, or what it is and what checking it cost.
fn verdict(
    kind: SignatureKind,
    refusal: Option<VerifyError>,
    hashes: &TweakableHash,
) -> Result<Verified, VerifyError> {
    match refusal {
        Some(cause) => Err(cause),
        None => Ok(Verified {
            kind,
            compressions: hashes.compressions(),
        }),
    }
}

/// The stateful path: `H_msg_sf`, the WOTS+C key, the climb to `sf_root`. Says why the
/// signature is refused, if it is.
fn verify_stateful(
    hashes: &mut TweakableHash,
    signature: &StatefulSignature<'_>,
    message: &BoundMessage<'_>,
    public_key: &PublicKey,
) -> Option<VerifyError> {
    let leaf_position = encode_leaf_position(signature.leaf.height, signature.leaf.index);
    let digest_key = DigestKey {
        randomizer: signature.randomizer,
        public_seed: &public_key.public_seed,
        root: &public_key.stateful_root,
    };
    let message_digest =
        stateful_message_digest(hashes.hashing(), &digest_key, &leaf_position, message);
    match stateful_root_from_signature(hashes, signature, &message_digest) {
        Ok(root) if root == public_key.stateful_root => None,
        Ok(_) => Some(VerifyError::StatefulRootMismatch),
        Err(rejected) => Some(VerifyError::WotsCCounterRejected {
            counter: rejected.counter,
        }),
    }
}

/// `fxmss_pubkey_from_sig`: the root a stateful signature on `message_digest` leads to, or the
/// rejection of its counter.
fn stateful_root_from_signature(
    hashes: &mut TweakableHash,
    signature: &StatefulSignature<'_>,
    message_digest: &[u8; SHA256_DIGEST_SIZE_BYTES],
) -> Result<HashValue, CounterRejected> {
    let leaf_prefix = AddressPrefix {
        height: signature.leaf.height,
        index: u64::from(signature.leaf.index),
    };
    match wots_c_public_key_from_signature(hashes, &signature.wots, message_digest, leaf_prefix) {
        Ok(leaf_public_key) => Ok(fxmss_root_from_leaf(
            hashes,
            leaf_public_key,
            signature.leaf,
            signature.authentication_path,
        )),
        Err(rejected) => Err(rejected),
    }
}

/// The stateless path (`slh_dsa_verify`): `H_msg_sl`, the FORS key, then one XMSS tree
/// per hypertree layer up to `sl_root`. Says why the signature is refused, if it is.
fn verify_stateless(
    hashes: &mut TweakableHash,
    signature: &StatelessSignature<'_>,
    message: &BoundMessage<'_>,
    public_key: &PublicKey,
) -> Option<VerifyError> {
    let digest_key = DigestKey {
        randomizer: signature.randomizer,
        public_seed: &public_key.public_seed,
        root: &public_key.stateless_root,
    };
    let digest = stateless_message_digest(hashes.hashing(), &digest_key, message);
    let fields = split_stateless_digest(&digest);
    let bottom_tree = AddressPrefix {
        height: 0,
        index: fields.tree_index,
    };
    let fors_public_key = fors_public_key_from_signature(
        hashes,
        &signature.fors_trees,
        &fields.fors_digest,
        bottom_tree,
        fields.leaf_index,
    );
    let root = hypertree_root(
        hashes,
        signature.layers,
        fors_public_key,
        fields.tree_index,
        fields.leaf_index,
    );
    if root == public_key.stateless_root {
        return None;
    }
    Some(VerifyError::StatelessRootMismatch)
}

/// `hypertree_verify`, without the final comparison: each layer's XMSS root is the
/// message the next layer up signs.
#[expect(
    clippy::indexing_slicing,
    reason = "`layers` holds the signature of each layer: its length is checked by the decoder"
)]
fn hypertree_root(
    hashes: &mut TweakableHash,
    layers: &[u8],
    fors_public_key: HashValue,
    bottom_tree_index: u64,
    bottom_leaf_index: u32,
) -> HashValue {
    let mut message = fors_public_key;
    let mut tree_index = bottom_tree_index;
    let mut leaf_index = bottom_leaf_index;
    let mut layer = 0;
    while layer < SPHX_LAYER_COUNT {
        let first_byte = SPHX_XMSS_SIGNATURE_SIZE_BYTES * usize::from(layer);
        let path_offset = first_byte + WOTS_TW_CHAINS_SIZE_BYTES;
        let chain_values = hash_values(&layers[first_byte..path_offset]);
        let layer_end = first_byte + SPHX_XMSS_SIGNATURE_SIZE_BYTES;
        let authentication_path = hash_values(&layers[path_offset..layer_end]);
        let tree = AddressPrefix {
            height: layer,
            index: tree_index,
        };
        let key_pair = WotsTwKeyPair {
            tree,
            keypair_index: leaf_index,
        };
        let wots_public_key =
            wots_tw_public_key_from_signature(hashes, &chain_values, &message, key_pair);
        message = xmss_root_from_leaf(
            hashes,
            wots_public_key,
            leaf_index,
            tree,
            &authentication_path,
        );
        leaf_index = low_bits_of_tree_index(tree_index);
        tree_index >>= SPHX_XMSS_HEIGHT;
        layer += 1;
    }
    message
}

/// `tree_index % 2**SPHX_XMSS_HEIGHT`: the leaf of the next layer up.
fn low_bits_of_tree_index(tree_index: u64) -> u32 {
    let low_bits = tree_index % (1 << SPHX_XMSS_HEIGHT);
    // Lossless: below `2**9`.
    low_bits as u32
}
