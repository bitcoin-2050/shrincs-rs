// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The stateful path of the signer: FXMSS roots (`fxmss_node`), WOTS+C grinding
//! (`wots_c_grind_to_constant_sum`) and FXMSS signatures (`fxmss_sign`).
//!
//! Which leaf signs is decided by the state counter, never here: this module signs with
//! the leaf it is given. `sign.rs` only reaches it with the counter of a reservation
//! (`state.rs`), whose record the caller has stored.

use alloc::vec::Vec;

use crate::address::{Address, AddressPrefix};
use crate::engine::{HashValue, MAX_LANES};
use crate::indexes::wots_c_constant_sum_indexes;
use crate::keys::{FxmssStructure, TreeShape};
use crate::params::{
    FXMSS_HEIGHT, HASH_SIZE_BYTES, SHA256_BLOCK_SIZE_BYTES, SHA256_DIGEST_SIZE_BYTES,
    WOTS_C_CHAIN_COUNT, WOTS_C_CONSTANT_SUM,
};
use crate::treehash::{
    LeafSource, RootAndPath, Tree, WotsCLeaves, all_leaves, all_nodes, path_from_nodes,
    root_and_path, subtree_root, wots_leaves,
};
use crate::trees::FxmssLeaf;
use crate::tweakable::{TweakableHash, grind_block};
use crate::wots_keys::WotsKey;

/// The deepest balanced tree whose nodes are kept: two megabytes.
const MAX_KEPT_DEPTH: u8 = 16;

/// The nodes of an FXMSS tree. None of them is a secret.
pub(crate) enum FxmssNodes {
    /// In an unbalanced tree, the right child `(1, h)` is a leaf and the left one `(0, h)` is on the spine, down to
    /// the two leaves of the bottom.
    Unbalanced {
        bottom_height: u8,
        /// `(1, h)`, from the bottom up.
        right_leaves: Vec<HashValue>,
        /// `(0, h)`, from the bottom up: a leaf, then the parent of each pair, the root last.
        spine: Vec<HashValue>,
    },
    /// Each level, from the leaves up to the root.
    Balanced { depth: u8, nodes: Vec<HashValue> },
}

impl FxmssNodes {
    /// Every node of the tree of a key, or `None` for a balanced one too deep to keep.
    pub(crate) fn compute(
        hashes: &mut TweakableHash,
        secret_seed: &HashValue,
        structure: FxmssStructure,
    ) -> Option<FxmssNodes> {
        let depth = structure.depth();
        match structure.shape() {
            TreeShape::Unbalanced => Some(unbalanced_nodes(hashes, secret_seed, structure)),
            TreeShape::Balanced if depth > MAX_KEPT_DEPTH => None,
            TreeShape::Balanced => {
                let leaves = balanced_leaves(secret_seed, structure);
                let nodes = all_nodes(hashes, &leaves, u32::from(depth));
                Some(FxmssNodes::Balanced { depth, nodes })
            }
        }
    }

    pub(crate) fn root(&self) -> HashValue {
        let nodes = match self {
            FxmssNodes::Unbalanced { spine, .. } => spine,
            FxmssNodes::Balanced { nodes, .. } => nodes,
        };
        nodes.last().copied().unwrap_or_default()
    }

    /// The authentication path of `leaf`: one sibling per level of its depth.
    pub(crate) fn path(&self, leaf: FxmssLeaf, path: &mut [HashValue]) {
        match self {
            FxmssNodes::Balanced { depth, nodes } => {
                let (path, _) = path.split_at_mut(path.len().min(usize::from(*depth)));
                path_from_nodes(nodes, u64::from(leaf.index), path);
            }
            FxmssNodes::Unbalanced {
                bottom_height,
                right_leaves,
                spine,
            } => {
                let level = usize::from(leaf.height.saturating_sub(*bottom_height));
                // The sibling of a right leaf is on the spine; those of its ancestors are right leaves, as all
                // those of the leaf at the bottom left.
                let on_the_spine = usize::from(leaf.index == 1);
                let siblings = spine
                    .iter()
                    .skip(level)
                    .take(on_the_spine)
                    .chain(right_leaves.iter().skip(level + on_the_spine));
                for (place, sibling) in path.iter_mut().zip(siblings) {
                    *place = *sibling;
                }
            }
        }
    }
}

/// `fxmss_node(sk_seed, 0, FXMSS_HEIGHT, ...)`: the stateful root, `sf_root`.
pub(crate) fn fxmss_root(
    hashes: &mut TweakableHash,
    secret_seed: &HashValue,
    structure: FxmssStructure,
) -> HashValue {
    match structure.shape() {
        TreeShape::Balanced => {
            let leaves = balanced_leaves(secret_seed, structure);
            subtree_root(hashes, &leaves, u32::from(structure.depth()), 0)
        }
        TreeShape::Unbalanced => unbalanced_nodes(hashes, secret_seed, structure).root(),
    }
}

/// The FXMSS authentication path of `leaf`: one sibling per level of its depth.
pub(crate) fn fxmss_authentication_path(
    hashes: &mut TweakableHash,
    secret_seed: &HashValue,
    structure: FxmssStructure,
    leaf: FxmssLeaf,
    path: &mut [HashValue],
) {
    match structure.shape() {
        TreeShape::Balanced => {
            let siblings = balanced_path(hashes, secret_seed, structure, leaf.index).path;
            for (place, sibling) in path.iter_mut().zip(siblings) {
                *place = sibling;
            }
        }
        TreeShape::Unbalanced => unbalanced_nodes(hashes, secret_seed, structure).path(leaf, path),
    }
}

fn balanced_leaves(secret_seed: &HashValue, structure: FxmssStructure) -> WotsCLeaves<'_> {
    WotsCLeaves {
        secret_seed,
        structure: structure.to_bytes(),
        leaf_height: FXMSS_HEIGHT - structure.depth(),
    }
}

/// The root of a balanced tree of any depth, and the path of one leaf, without its other nodes.
fn balanced_path(
    hashes: &mut TweakableHash,
    secret_seed: &HashValue,
    structure: FxmssStructure,
    leaf_index: u32,
) -> RootAndPath {
    let tree = Tree {
        source: &balanced_leaves(secret_seed, structure),
        height: u32::from(structure.depth()),
        first_leaf_index: 0,
        wanted_leaf: u64::from(leaf_index),
    };
    root_and_path(hashes, tree)
}

fn unbalanced_nodes(
    hashes: &mut TweakableHash,
    secret_seed: &HashValue,
    structure: FxmssStructure,
) -> FxmssNodes {
    let bottom_height = FXMSS_HEIGHT - structure.depth();
    let leaves = UnbalancedLeaves {
        secret_seed,
        structure: structure.to_bytes(),
        bottom_height,
    };
    let mut right_leaves = all_leaves(hashes, &leaves, usize::from(structure.depth()) + 1);
    let mut node = right_leaves.pop().unwrap_or_default();
    let mut spine = Vec::with_capacity(right_leaves.len() + 1);
    spine.push(node);
    for (right_leaf, parent_height) in right_leaves
        .iter()
        .zip(bottom_height.saturating_add(1)..=FXMSS_HEIGHT)
    {
        let parent = Address::fxmss_tree(AddressPrefix {
            height: parent_height,
            index: 0,
        });
        node = hashes.node_hash(&parent, &node, right_leaf);
        spine.push(node);
    }
    FxmssNodes::Unbalanced {
        bottom_height,
        right_leaves,
        spine,
    }
}

/// The leaves of an unbalanced tree: the right ones `(1, h)`, from the bottom up, then the one at the bottom left.
struct UnbalancedLeaves<'key> {
    secret_seed: &'key HashValue,
    structure: [u8; 2],
    bottom_height: u8,
}

impl UnbalancedLeaves<'_> {
    fn leaf(&self, number: u64) -> AddressPrefix {
        let height = u64::from(self.bottom_height) + number;
        match u8::try_from(height) {
            Ok(height) if height < FXMSS_HEIGHT => AddressPrefix { height, index: 1 },
            _ => AddressPrefix {
                height: self.bottom_height,
                index: 0,
            },
        }
    }
}

impl LeafSource for UnbalancedLeaves<'_> {
    fn leaves(&self, hashes: &mut TweakableHash, first_leaf_index: u64, leaves: &mut [HashValue]) {
        wots_leaves(hashes, self.secret_seed, leaves, |number| {
            WotsKey::FxmssLeaf {
                leaf: self.leaf(first_leaf_index + number),
                structure: self.structure,
            }
        });
    }

    fn node_address(&self, height: u32, _index: u64) -> Address {
        let height = u8::try_from(height).unwrap_or(FXMSS_HEIGHT);
        Address::fxmss_tree(AddressPrefix {
            height: self.bottom_height.saturating_add(height),
            index: 0,
        })
    }

    #[cfg(any(feature = "arm-sha2", feature = "x86-sha-ni"))]
    fn numbered_nodes(&self) -> Option<Address> {
        None
    }

    fn chunk_height(&self) -> u32 {
        0
    }
}

/// The smallest counter that maps `message_digest` to a constant-sum index set, with
/// that set (`wots_c_grind_to_constant_sum`). Four counters are hashed at once and
/// checked in increasing order, so the smallest valid one is always the one returned.
/// `None` once all `2**16` counters fail, which the BIP shows practically impossible.
pub(crate) fn grind_counter(
    hashes: &mut TweakableHash,
    message_digest: &[u8; SHA256_DIGEST_SIZE_BYTES],
    leaf: AddressPrefix,
) -> Option<(u16, [u8; WOTS_C_CHAIN_COUNT])> {
    let grind_address = Address::wots_c_grind(leaf);
    #[cfg(any(feature = "arm-sha2", feature = "x86-sha-ni"))]
    {
        let mut found = None;
        let block_of_counter_zero = grind_block(&grind_address, message_digest, 0);
        if hashes.whole_grind(&block_of_counter_zero, WOTS_C_CONSTANT_SUM, &mut found) {
            let (counter, grind_hash) = found?;
            return wots_c_constant_sum_indexes(&grind_hash).map(|indexes| (counter, indexes));
        }
    }
    let mut blocks = [[0; SHA256_BLOCK_SIZE_BYTES]; MAX_LANES];
    let mut grind_hashes = [[0; HASH_SIZE_BYTES]; MAX_LANES];
    let mut counters = [0_u16; MAX_LANES];
    for first_counter in (0..=u32::from(u16::MAX)).step_by(MAX_LANES) {
        for ((block, counter), candidate) in
            blocks.iter_mut().zip(&mut counters).zip(first_counter..)
        {
            // Lossless: the groups of four tile `0..=u16::MAX` exactly.
            *counter = u16::try_from(candidate).unwrap_or(u16::MAX);
            *block = grind_block(&grind_address, message_digest, *counter);
        }
        hashes.hash_blocks(&blocks, &mut grind_hashes);
        for (grind_hash, counter) in grind_hashes.iter().zip(counters) {
            if sum_of_digits(grind_hash) != WOTS_C_CONSTANT_SUM {
                continue;
            }
            if let Some(indexes) = wots_c_constant_sum_indexes(grind_hash) {
                return Some((counter, indexes));
            }
        }
    }
    None
}

const _: () = assert!((u16::MAX as usize + 1).is_multiple_of(MAX_LANES));

/// The sum of the 32 digits of a hash in base 16, eight bytes at a time: one candidate in 65 has the right one.
fn sum_of_digits(hash: &HashValue) -> u32 {
    const LOW_DIGITS: u64 = 0x0f0f_0f0f_0f0f_0f0f;
    const ONE_IN_EACH_BYTE: u64 = 0x0101_0101_0101_0101;
    let (halves, _) = hash.as_chunks::<8>();
    halves
        .iter()
        .map(|half| {
            let bytes = u64::from_le_bytes(*half);
            // At most 30 in each byte, and 240 for the eight: the product holds their sum in its last byte.
            let sums = (bytes & LOW_DIGITS) + ((bytes >> 4) & LOW_DIGITS);
            u32::from(sums.wrapping_mul(ONE_IN_EACH_BYTE).to_be_bytes()[0])
        })
        .sum()
}
