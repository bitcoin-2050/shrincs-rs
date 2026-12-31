// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Climbing Merkle authentication paths: XMSS (FIPS 205, Algorithm 11), FXMSS (BIP 363,
//! `fxmss_pubkey_from_sig`) and FORS (FIPS 205, Algorithm 17).
//!
//! Each `H` call addresses the node it computes, the parent, never its children; the
//! left child comes first ("On Merkle Tree Positions").

use crate::address::{Address, AddressPrefix, ForsNode};
use crate::engine::{Block, HashValue};
use crate::hash_values::{hash_value_at, joined_values};
use crate::indexes::base_2b;
use crate::params::{
    FORS_DIGEST_SIZE_BYTES, FORS_ROOTS_SIZE_BYTES, FORS_TREE_SIGNATURE_SIZE_BYTES, HASH_SIZE_BYTES,
    SHA256_BLOCK_SIZE_BYTES, SPHX_FORS_COUNT, SPHX_FORS_HEIGHT, SPHX_XMSS_HEIGHT,
};
use crate::tweakable::{TweakableHash, f_block, h_block};
#[cfg(any(feature = "arm-sha2", feature = "x86-sha-ni"))]
use crate::wots::WotsTwKeyPair;

/// Which side of its parent a node is on, from the bit of its index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    Left,
    Right,
}

impl Side {
    fn of_index(node_index: u64) -> Side {
        if node_index.is_multiple_of(2) {
            return Side::Left;
        }
        Side::Right
    }
}

/// `node` and its sibling, in the order `H` takes them.
fn ordered_children<'value>(
    node: &'value HashValue,
    sibling: &'value HashValue,
    node_side: Side,
) -> (&'value HashValue, &'value HashValue) {
    match node_side {
        Side::Left => (node, sibling),
        Side::Right => (sibling, node),
    }
}

/// `xmss_pubkey_from_sig`, lines after the WOTS-TW key: climbs from the leaf at
/// `keypair_index` of the XMSS tree at `tree` to the tree's root.
#[expect(
    clippy::indexing_slicing,
    reason = "one node of the path for each level"
)]
pub(crate) fn xmss_root_from_leaf(
    hashes: &mut TweakableHash,
    leaf: HashValue,
    keypair_index: u32,
    tree: AddressPrefix,
    authentication_path: &[HashValue; SPHX_XMSS_HEIGHT as usize],
) -> HashValue {
    let mut node = leaf;
    #[cfg(any(feature = "arm-sha2", feature = "x86-sha-ni"))]
    if let Some(root) = hashes.whole_climb(
        &Address::xmss_tree(tree, 0, 0),
        keypair_index,
        &leaf,
        authentication_path,
    ) {
        return root;
    }
    let mut level = 0;
    while level < SPHX_XMSS_HEIGHT {
        let sibling = &authentication_path[level as usize];
        let parent_height = level + 1;
        let parent_index = keypair_index >> parent_height;
        let parent = Address::xmss_tree(tree, parent_height, parent_index);
        let side = Side::of_index(u64::from(keypair_index >> level));
        let (left, right) = ordered_children(&node, sibling, side);
        node = hashes.node_hash(&parent, left, right);
        level += 1;
    }
    node
}

/// The position of an FXMSS leaf: its height (`FXMSS_HEIGHT` minus its depth) and its
/// index in its layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FxmssLeaf {
    pub(crate) height: u8,
    pub(crate) index: u32,
}

impl FxmssLeaf {
    /// `FXMSS_HEIGHT` minus the leaf's depth: the indicator byte of its signatures.
    #[must_use]
    pub fn height(self) -> u8 {
        self.height
    }

    /// The leaf's index in its layer, from the left.
    #[must_use]
    pub fn index(self) -> u32 {
        self.index
    }
}

/// `fxmss_pubkey_from_sig`, after the WOTS+C key: climbs one level per node of the
/// authentication path to the FXMSS root.
pub(crate) fn fxmss_root_from_leaf(
    hashes: &mut TweakableHash,
    leaf_public_key: HashValue,
    leaf: FxmssLeaf,
    authentication_path: &[u8],
) -> HashValue {
    let node_count = authentication_path.len() / HASH_SIZE_BYTES;
    let mut node = leaf_public_key;
    let mut ancestor_index = u64::from(leaf.index);
    let mut parent_height = leaf.height;
    let mut level = 0;
    while level < node_count {
        let sibling = hash_value_at(authentication_path, HASH_SIZE_BYTES * level);
        // The path has `FXMSS_HEIGHT - leaf.height` nodes (checked by the decoder), so
        // the parent height never passes `FXMSS_HEIGHT`.
        parent_height = parent_height.saturating_add(1);
        let parent_prefix = AddressPrefix {
            height: parent_height,
            index: ancestor_index >> 1,
        };
        let parent = Address::fxmss_tree(parent_prefix);
        let (left, right) = ordered_children(&node, &sibling, Side::of_index(ancestor_index));
        node = hashes.node_hash(&parent, left, right);
        ancestor_index >>= 1;
        level += 1;
    }
    node
}

/// A FORS signature: `FORS_TREE_SIGNATURE_SIZE_BYTES` for each tree, the revealed preimage then the
/// nodes of its path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ForsSignature<'signature> {
    pub(crate) bytes: &'signature [u8],
}

/// `fors_pubkey_from_sig`: the FORS public key a signature on `message_digest` implies.
pub(crate) fn fors_public_key_from_signature(
    hashes: &mut TweakableHash,
    signature: &ForsSignature<'_>,
    message_digest: &[u8; FORS_DIGEST_SIZE_BYTES],
    tree: AddressPrefix,
    keypair_index: u32,
) -> HashValue {
    let leaf_indexes = fors_leaf_indexes(message_digest);
    #[cfg(any(feature = "arm-sha2", feature = "x86-sha-ni"))]
    if let Some(public_key) = hashes.whole_fors_key_from_signature(
        signature,
        &leaf_indexes,
        WotsTwKeyPair {
            tree,
            keypair_index,
        },
    ) {
        return public_key;
    }
    climb_fors_trees(hashes, signature.bytes, &leaf_indexes, tree, keypair_index)
}

/// The ten trees climb in lockstep, one level at a time, their hashes side by side; their roots
/// give the public key.
#[expect(clippy::indexing_slicing, reason = "one block for each tree")]
fn climb_fors_trees(
    hashes: &mut TweakableHash,
    tree_signatures: &[u8],
    leaf_indexes: &[u32; SPHX_FORS_COUNT],
    tree: AddressPrefix,
    keypair_index: u32,
) -> HashValue {
    let mut blocks = [[0; SHA256_BLOCK_SIZE_BYTES]; SPHX_FORS_COUNT];
    let mut tree_number = 0;
    while tree_number < SPHX_FORS_COUNT {
        let preimage = hash_value_at(
            tree_signatures,
            FORS_TREE_SIGNATURE_SIZE_BYTES * tree_number,
        );
        let leaf = ForsNode {
            height: 0,
            index: leaf_indexes[tree_number],
        };
        let leaf_address = Address::fors_tree(tree, keypair_index, leaf);
        blocks[tree_number] = f_block(&leaf_address, &preimage);
        tree_number += 1;
    }
    let mut nodes = [[0; HASH_SIZE_BYTES]; SPHX_FORS_COUNT];
    hashes.hash_blocks(&blocks, &mut nodes);
    let mut level = 0;
    while level < SPHX_FORS_HEIGHT {
        let climb = ForsLevel {
            level,
            tree,
            keypair_index,
        };
        climb.fill_parent_blocks(&mut blocks, &nodes, tree_signatures, leaf_indexes);
        hashes.hash_blocks(&blocks, &mut nodes);
        level += 1;
    }
    let roots_address = Address::fors_roots(tree, keypair_index);
    let roots: [u8; FORS_ROOTS_SIZE_BYTES] = joined_values(&nodes);
    hashes.compress_values(&roots_address, &roots)
}

/// One level of the FORS climb.
#[derive(Clone, Copy)]
struct ForsLevel {
    level: u32,
    tree: AddressPrefix,
    keypair_index: u32,
}

impl ForsLevel {
    /// The `H` blocks that compute each tree's node one level up.
    #[expect(
        clippy::indexing_slicing,
        reason = "one block, one node and one leaf index for each tree"
    )]
    fn fill_parent_blocks(
        self,
        blocks: &mut [Block; SPHX_FORS_COUNT],
        nodes: &[HashValue; SPHX_FORS_COUNT],
        tree_signatures: &[u8],
        leaf_indexes: &[u32; SPHX_FORS_COUNT],
    ) {
        // The path comes after the preimage.
        let place_in_tree = HASH_SIZE_BYTES * (self.level as usize + 1);
        let mut tree_number = 0;
        while tree_number < SPHX_FORS_COUNT {
            let first_byte = FORS_TREE_SIGNATURE_SIZE_BYTES * tree_number + place_in_tree;
            let sibling = hash_value_at(tree_signatures, first_byte);
            let leaf_index = leaf_indexes[tree_number];
            let parent = ForsNode {
                height: self.level + 1,
                index: leaf_index >> (self.level + 1),
            };
            let parent_address = Address::fors_tree(self.tree, self.keypair_index, parent);
            let side = Side::of_index(u64::from(leaf_index >> self.level));
            let (left, right) = ordered_children(&nodes[tree_number], &sibling, side);
            blocks[tree_number] = h_block(&parent_address, left, right);
            tree_number += 1;
        }
    }
}

/// The forest-wide index of the revealed leaf of each tree:
/// `i * 2**SPHX_FORS_HEIGHT + base_2b(md, a, k)[i]` (FIPS 205, Algorithm 17, line 6).
#[expect(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    reason = "ten trees, and as many indexes"
)]
fn fors_leaf_indexes(message_digest: &[u8; FORS_DIGEST_SIZE_BYTES]) -> [u32; SPHX_FORS_COUNT] {
    let in_tree_indexes = base_2b::<SPHX_FORS_COUNT>(message_digest, SPHX_FORS_HEIGHT);
    let mut leaf_indexes = [0; SPHX_FORS_COUNT];
    let mut tree_number = 0;
    while tree_number < SPHX_FORS_COUNT {
        let first_index = (tree_number as u32) << SPHX_FORS_HEIGHT;
        leaf_indexes[tree_number] = first_index + u32::from(in_tree_indexes[tree_number]);
        tree_number += 1;
    }
    leaf_indexes
}

#[cfg(test)]
mod tests {
    use super::{FxmssLeaf, fxmss_root_from_leaf};
    use crate::address::{Address, AddressPrefix};
    use crate::engine::{HashEngine, Sha256Engine};
    use crate::params::FXMSS_HEIGHT;
    use crate::tweakable::TweakableHash;

    /// A path longer than the levels above its leaf stays at the height of the root.
    #[test]
    fn breaking_a_path_longer_than_the_tree_stays_at_the_height_of_the_root() {
        let mut hashes = TweakableHash::new(HashEngine::new(Sha256Engine::fastest()), &[1; 16]);
        let leaf = FxmssLeaf {
            height: FXMSS_HEIGHT,
            index: 0,
        };
        let root = fxmss_root_from_leaf(&mut hashes, [2; 16], leaf, &[3; 16]);
        let root_address = Address::fxmss_tree(AddressPrefix {
            height: FXMSS_HEIGHT,
            index: 0,
        });
        let expected = hashes.node_hash(&root_address, &[2; 16], &[3; 16]);
        assert_eq!(root, expected);
    }
}
