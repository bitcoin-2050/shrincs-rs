// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! SHRINCS keys (BIP 363, "SHRINCS Keys", "FXMSS", `shrincs_keygen`): the FXMSS tree
//! structure, the secret key and its encoding, and key generation.

use alloc::boxed::Box;
use std::fmt;

use crate::address::AddressPrefix;
use crate::engine::{HashEngine, HashValue, Sha256Engine};
use crate::fxmss_sign::fxmss_root;
use crate::params::{
    BXMSS_MAX_DEPTH, FXMSS_HEIGHT, FXMSS_INDEX_BITS, HASH_SIZE_BYTES, PUBLIC_KEY_SIZE_BYTES,
    SECRET_KEY_SIZE_BYTES, SEED_SIZE_BYTES, SPHX_LAYER_COUNT, SPHX_XMSS_HEIGHT,
};
use crate::secret::{scrub_stack, wipe};
use crate::treehash::{WotsTwLeaves, subtree_root};
use crate::trees::FxmssLeaf;
use crate::tweakable::TweakableHash;
use crate::verify::PublicKey;

/// The FXMSS shape flags ("Tree Shapes").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TreeShape {
    /// `FXMSS_SHAPE_UNBALANCED`: a left-leaning spine; signature `c` sits at depth `c + 1`,
    /// the last two at the full depth. `depth + 1` signatures.
    Unbalanced = 0,
    /// `FXMSS_SHAPE_BALANCED`: every leaf at the full depth. `2**depth` signatures.
    Balanced = 1,
}

/// A supported FXMSS tree structure: a shape and a depth of 1 to 255 (unbalanced) or 1
/// to 32 (balanced). The constructor refuses every other pair, as `shrincs_keygen` and
/// `shrincs_sign` return `InvalidFxmssStructure`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FxmssStructure {
    shape: TreeShape,
    depth: u8,
}

/// Why a key cannot be generated, read or used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyError {
    /// `InvalidFxmssStructure`: an unknown shape, a depth of zero, or a balanced depth
    /// above `BXMSS_MAX_DEPTH`.
    InvalidFxmssStructure {
        /// The shape byte.
        shape_byte: u8,
        /// The depth byte.
        depth: u8,
    },
    /// A secret key is not 82 bytes long.
    SecretKeyLength {
        /// The key's length.
        length_bytes: usize,
    },
    /// The secret key is not the one its own seed and structure give: a root does not match.
    Inconsistent,
}

impl fmt::Display for KeyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SHRINCS key refused: ")?;
        match self {
            KeyError::InvalidFxmssStructure {
                shape_byte: 0,
                depth,
            } => write!(
                formatter,
                "an unbalanced tree has a depth from 1 to 255, not {depth}"
            ),
            KeyError::InvalidFxmssStructure {
                shape_byte: 1,
                depth,
            } => write!(
                formatter,
                "a balanced tree has a depth from 1 to {BXMSS_MAX_DEPTH}, not {depth}"
            ),
            KeyError::InvalidFxmssStructure { shape_byte, .. } => write!(
                formatter,
                "a tree is unbalanced, 0, or balanced, 1: its shape is not {shape_byte}"
            ),
            KeyError::SecretKeyLength { length_bytes } => write!(
                formatter,
                "a secret key has {SECRET_KEY_SIZE_BYTES} bytes, not {length_bytes}"
            ),
            KeyError::Inconsistent => {
                formatter.write_str("its roots are not those its own seed gives")
            }
        }
    }
}

impl std::error::Error for KeyError {}

impl FxmssStructure {
    /// The structure of a shape and a depth.
    ///
    /// # Errors
    ///
    /// [`KeyError::InvalidFxmssStructure`] for a depth of zero, or a balanced depth above 32.
    pub fn new(shape: TreeShape, depth: u8) -> Result<FxmssStructure, KeyError> {
        FxmssStructure::from_bytes([shape as u8, depth])
    }

    /// The structure of the two bytes `sf_structure`: the shape byte, then the depth.
    ///
    /// # Errors
    ///
    /// [`KeyError::InvalidFxmssStructure`] for an unknown shape, a depth of zero, or a
    /// balanced depth above 32.
    pub fn from_bytes(structure: [u8; 2]) -> Result<FxmssStructure, KeyError> {
        let [shape_byte, depth] = structure;
        let invalid = KeyError::InvalidFxmssStructure { shape_byte, depth };
        let shape = match shape_byte {
            0 => TreeShape::Unbalanced,
            1 => TreeShape::Balanced,
            _ => return Err(invalid),
        };
        let is_too_deep = shape == TreeShape::Balanced && depth > BXMSS_MAX_DEPTH;
        if depth == 0 || is_too_deep {
            return Err(invalid);
        }
        Ok(FxmssStructure { shape, depth })
    }

    /// The two bytes `sf_structure`.
    #[must_use]
    pub fn to_bytes(self) -> [u8; 2] {
        [self.shape as u8, self.depth]
    }

    /// The shape.
    #[must_use]
    pub fn shape(self) -> TreeShape {
        self.shape
    }

    /// The depth of the deepest leaf.
    #[must_use]
    pub fn depth(self) -> u8 {
        self.depth
    }

    /// How many stateful signatures the tree allows: `depth + 1` or `2**depth`.
    #[must_use]
    pub fn signature_budget(self) -> u64 {
        match self.shape {
            TreeShape::Unbalanced => u64::from(self.depth) + 1,
            TreeShape::Balanced => 1 << self.depth,
        }
    }

    /// `shrincs_sf_leaf_select`: the leaf of state counter `state_counter`, or `None`
    /// once the budget is spent.
    #[must_use]
    pub fn leaf_for_counter(self, state_counter: u64) -> Option<FxmssLeaf> {
        let depth = u64::from(self.depth);
        match self.shape {
            TreeShape::Unbalanced if state_counter == depth => Some(FxmssLeaf {
                height: FXMSS_HEIGHT - self.depth,
                index: 0,
            }),
            TreeShape::Unbalanced => {
                let leaf_depth = u8::try_from(state_counter.checked_add(1)?).ok()?;
                let is_on_the_spine = state_counter < depth;
                is_on_the_spine.then_some(FxmssLeaf {
                    height: FXMSS_HEIGHT - leaf_depth,
                    index: 1,
                })
            }
            TreeShape::Balanced => {
                let index = u32::try_from(state_counter).ok()?;
                let fits = state_counter < self.signature_budget();
                fits.then_some(FxmssLeaf {
                    height: FXMSS_HEIGHT - self.depth,
                    index,
                })
            }
        }
    }
}

const _: () = assert!(BXMSS_MAX_DEPTH as u32 <= FXMSS_INDEX_BITS);

/// A SHRINCS secret key: `sk_seed + sk_prf + pk_seed + sl_root + sf_structure + sf_root`.
///
/// Its two secret seeds live on the heap, and are zeroed when the key is dropped: moving the key
/// copies a pointer, never the seeds.
pub struct SecretKey {
    seeds: Box<SecretSeeds>,
    pub(crate) public_seed: HashValue,
    pub(crate) stateless_root: HashValue,
    pub(crate) structure: FxmssStructure,
    pub(crate) stateful_root: HashValue,
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretKey(..)")
    }
}

/// `sk_seed` and `sk_prf`, the only secret parts of a key.
struct SecretSeeds {
    secret_seed: HashValue,
    message_seed: HashValue,
}

impl Drop for SecretSeeds {
    fn drop(&mut self) {
        wipe(&mut self.secret_seed);
        wipe(&mut self.message_seed);
    }
}

impl SecretKey {
    /// `sk_seed`.
    pub(crate) fn secret_seed(&self) -> &HashValue {
        &self.seeds.secret_seed
    }

    /// `sk_prf`.
    pub(crate) fn message_seed(&self) -> &HashValue {
        &self.seeds.message_seed
    }

    /// Reads the 82 bytes of a secret key. The BIP requires that an imported key equal
    /// the output of key generation for its seed and structure; [`SecretKey::is_consistent_with`]
    /// checks it, at the cost of a key generation.
    ///
    /// # Errors
    ///
    /// [`KeyError::SecretKeyLength`], or [`KeyError::InvalidFxmssStructure`] when the
    /// structure bytes are not supported.
    pub fn from_bytes(bytes: &[u8]) -> Result<SecretKey, KeyError> {
        let key = SecretKey::read_bytes(bytes);
        scrub_stack();
        key
    }

    /// [`SecretKey::from_bytes`], before the stack is scrubbed: an error leaves the seeds it had
    /// already read in this frame.
    #[inline(never)]
    fn read_bytes(bytes: &[u8]) -> Result<SecretKey, KeyError> {
        let length_error = KeyError::SecretKeyLength {
            length_bytes: bytes.len(),
        };
        let key_bytes =
            <&[u8; SECRET_KEY_SIZE_BYTES]>::try_from(bytes).map_err(|_| length_error)?;
        let mut fields = key_bytes.iter().copied();
        let secret_seed = take_hash_value(&mut fields);
        let message_seed = take_hash_value(&mut fields);
        let public_seed = take_hash_value(&mut fields);
        let stateless_root = take_hash_value(&mut fields);
        let structure_bytes = [fields.next().unwrap_or(0), fields.next().unwrap_or(0)];
        let structure = FxmssStructure::from_bytes(structure_bytes)?;
        let stateful_root = take_hash_value(&mut fields);
        Ok(SecretKey {
            seeds: Box::new(SecretSeeds {
                secret_seed,
                message_seed,
            }),
            public_seed,
            stateless_root,
            structure,
            stateful_root,
        })
    }

    /// The 82 bytes of the key. The copy is yours: [`wipe`](crate::wipe) it when you no longer need it. Giving it
    /// back may copy it once more on your stack. [`SecretKey::write_to`] leaves no other copy.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SECRET_KEY_SIZE_BYTES] {
        let mut bytes = [0; SECRET_KEY_SIZE_BYTES];
        self.write_to(&mut bytes);
        bytes
    }

    /// Writes the 82 bytes of the key straight into `bytes`, and nowhere else. They are yours to
    /// [`wipe`](crate::wipe).
    pub fn write_to(&self, bytes: &mut [u8; SECRET_KEY_SIZE_BYTES]) {
        self.write_bytes(bytes);
        scrub_stack();
    }

    /// [`SecretKey::write_to`], before the stack is scrubbed.
    #[inline(never)]
    fn write_bytes(&self, bytes: &mut [u8; SECRET_KEY_SIZE_BYTES]) {
        let structure = self.structure.to_bytes();
        let parts: [&[u8]; 6] = [
            self.secret_seed(),
            self.message_seed(),
            &self.public_seed,
            &self.stateless_root,
            &structure,
            &self.stateful_root,
        ];
        for (slot, byte) in bytes.iter_mut().zip(parts.into_iter().flatten()) {
            *slot = *byte;
        }
    }

    /// `shrincs_pubkey_from_seckey`.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        PublicKey::from_parts(self.public_seed, self.stateless_root, self.stateful_root)
    }

    /// The FXMSS structure.
    #[must_use]
    pub fn structure(&self) -> FxmssStructure {
        self.structure
    }

    /// True when the key equals the output of key generation for its own seed and
    /// structure ("SHRINCS Keys": an imported key MUST be checked).
    ///
    /// It sees any change but one: no root depends on `sk_prf`, bytes 16 to 31, the secret that
    /// signatures draw their randomness from, so a change there gives `true`. The public key is then the
    /// same, and the leaves used are still used.
    ///
    /// It costs what making the key costs, and the key itself says how much: for one that comes from a
    /// file or from somebody, take [`SecretKey::is_consistent_with`].
    #[must_use]
    pub fn is_consistent(&self, engine: Sha256Engine) -> bool {
        let is_consistent = self.regenerates_itself(engine);
        scrub_stack();
        is_consistent
    }

    /// [`SecretKey::is_consistent`] for a key that must have this structure, as those of your program
    /// have. Another one is refused at once. One bit changed in a file makes a balanced tree of depth 26
    /// out of one of depth 10: its 67 million leaves would take minutes, and those of depth 32 hours.
    #[must_use]
    pub fn is_consistent_with(&self, structure: FxmssStructure, engine: Sha256Engine) -> bool {
        self.structure == structure && self.is_consistent(engine)
    }

    /// [`SecretKey::is_consistent`], before the stack is scrubbed. The new key has the seeds and the
    /// structure of this one, copied: only the roots can differ, and comparing the public keys sees them.
    /// Comparing the seeds too would leave them in the registers of the processor.
    #[inline(never)]
    fn regenerates_itself(&self, engine: Sha256Engine) -> bool {
        let mut seed = [0; SEED_SIZE_BYTES];
        let seeds = self
            .secret_seed()
            .iter()
            .chain(self.message_seed())
            .chain(&self.public_seed);
        for (slot, byte) in seed.iter_mut().zip(seeds) {
            *slot = *byte;
        }
        let regenerated = generate_keys_with_engine(engine, &seed, self.structure);
        wipe(&mut seed);
        regenerated.public_key().to_bytes() == self.public_key().to_bytes()
    }
}

fn take_hash_value(fields: &mut impl Iterator<Item = u8>) -> HashValue {
    let mut value = [0; HASH_SIZE_BYTES];
    for (slot, byte) in value.iter_mut().zip(fields) {
        *slot = byte;
    }
    value
}

/// `shrincs_keygen` with the fastest engine: the secret key and the public key of a 48-byte seed and
/// an FXMSS structure.
///
/// The seed is 48 bytes of the operating system's random generator. The BIP also allows a seed
/// derived from a secret key with a KDF or a PRF, when nobody without that secret can tell it from
/// random bytes.
#[must_use]
pub fn generate_keys(seed: &[u8; SEED_SIZE_BYTES], structure: FxmssStructure) -> SecretKey {
    generate_keys_with_engine(Sha256Engine::fastest(), seed, structure)
}

/// `shrincs_keygen` with a chosen engine. The public key is `secret_key.public_key()`.
#[must_use]
pub fn generate_keys_with_engine(
    engine: Sha256Engine,
    seed: &[u8; SEED_SIZE_BYTES],
    structure: FxmssStructure,
) -> SecretKey {
    let (secret_key, _compressions) = generate_keys_counting(engine, seed, structure);
    secret_key
}

/// `shrincs_keygen`, and the SHA-256 compressions it ran (the `pk_seed` block
/// included), to check them against the BIP's "Key Generation" table.
#[must_use]
pub fn generate_keys_counting(
    engine: Sha256Engine,
    seed: &[u8; SEED_SIZE_BYTES],
    structure: FxmssStructure,
) -> (SecretKey, u64) {
    let key_and_count = generate_keys_unscrubbed(engine, seed, structure);
    scrub_stack();
    key_and_count
}

/// [`generate_keys_counting`], before the stack is scrubbed.
#[inline(never)]
fn generate_keys_unscrubbed(
    engine: Sha256Engine,
    seed: &[u8; SEED_SIZE_BYTES],
    structure: FxmssStructure,
) -> (SecretKey, u64) {
    let (seeds, _) = seed.as_chunks::<HASH_SIZE_BYTES>();
    let mut seed_parts = seeds.iter().copied();
    let secret_seed = seed_parts.next().unwrap_or_default();
    let message_seed = seed_parts.next().unwrap_or_default();
    let public_seed = seed_parts.next().unwrap_or_default();
    let mut hashes = TweakableHash::new(HashEngine::new(engine), &public_seed);
    let top_tree = AddressPrefix {
        height: SPHX_LAYER_COUNT - 1,
        index: 0,
    };
    let top_leaves = WotsTwLeaves {
        secret_seed: &secret_seed,
        tree: top_tree,
    };
    let stateless_root = subtree_root(&mut hashes, &top_leaves, SPHX_XMSS_HEIGHT, 0);
    let stateful_root = fxmss_root(&mut hashes, &secret_seed, structure);
    let secret_key = SecretKey {
        seeds: Box::new(SecretSeeds {
            secret_seed,
            message_seed,
        }),
        public_seed,
        stateless_root,
        structure,
        stateful_root,
    };
    (secret_key, hashes.compressions())
}

const _: () = assert!(PUBLIC_KEY_SIZE_BYTES == 3 * HASH_SIZE_BYTES);
