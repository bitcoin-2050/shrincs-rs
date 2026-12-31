// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Climbing Merkle authentication paths: XMSS (FIPS 205, Algorithm 11), FXMSS (BIP 363,
//! `fxmss_pubkey_from_sig`) and FORS (FIPS 205, Algorithm 17).
//!
//! Each `H` call addresses the node it computes, the parent, never its children; the
//! left child comes first ("On Merkle Tree Positions").

use crate::earlier_forms::address::{Address, AddressPrefix, ForsNode};
use crate::earlier_forms::engine::{Block, HashValue};
use crate::earlier_forms::tweakable::{TweakableHash, f_block, h_block};
use crate::indexes::base_2b;
use crate::params::{
    FORS_DIGEST_SIZE_BYTES, HASH_SIZE_BYTES, SHA256_BLOCK_SIZE_BYTES, SPHX_FORS_COUNT,
    SPHX_FORS_HEIGHT, SPHX_XMSS_HEIGHT,
};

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
pub(crate) fn xmss_root_from_leaf(
    hashes: &mut TweakableHash,
    leaf: HashValue,
    keypair_index: u32,
    tree: AddressPrefix,
    authentication_path: &[HashValue; SPHX_XMSS_HEIGHT as usize],
) -> HashValue {
    let mut node = leaf;
    for (level, sibling) in (0_u32..).zip(authentication_path) {
        let parent_height = level + 1;
        let parent_index = keypair_index >> parent_height;
        let parent = Address::xmss_tree(tree, parent_height, parent_index);
        let side = Side::of_index(u64::from(keypair_index >> level));
        let (left, right) = ordered_children(&node, sibling, side);
        node = hashes.node_hash(&parent, left, right);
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
    authentication_path: &[HashValue],
) -> HashValue {
    let mut node = leaf_public_key;
    let mut ancestor_index = u64::from(leaf.index);
    let mut parent_height = leaf.height;
    for sibling in authentication_path {
        // The path has `FXMSS_HEIGHT - leaf.height` nodes (checked by the decoder), so
        // the parent height never passes `FXMSS_HEIGHT`.
        parent_height = parent_height.saturating_add(1);
        let parent_prefix = AddressPrefix {
            height: parent_height,
            index: ancestor_index >> 1,
        };
        let parent = Address::fxmss_tree(parent_prefix);
        let (left, right) = ordered_children(&node, sibling, Side::of_index(ancestor_index));
        node = hashes.node_hash(&parent, left, right);
        ancestor_index >>= 1;
    }
    node
}

/// One FORS tree of a FORS signature: the revealed preimage and its path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ForsTreeSignature<'signature> {
    pub(crate) preimage: &'signature HashValue,
    pub(crate) authentication_path: &'signature [HashValue; SPHX_FORS_HEIGHT as usize],
}

/// `fors_pubkey_from_sig`: the FORS public key a signature on `message_digest` implies.
/// The ten trees climb in lockstep, one level at a time, their hashes side by side.
pub(crate) fn fors_public_key_from_signature(
    hashes: &mut TweakableHash,
    trees: &[ForsTreeSignature<'_>; SPHX_FORS_COUNT],
    message_digest: &[u8; FORS_DIGEST_SIZE_BYTES],
    tree: AddressPrefix,
    keypair_index: u32,
) -> HashValue {
    let leaf_indexes = fors_leaf_indexes(message_digest);
    let mut blocks = [[0; SHA256_BLOCK_SIZE_BYTES]; SPHX_FORS_COUNT];
    for ((block, signature), leaf_index) in blocks.iter_mut().zip(trees).zip(leaf_indexes) {
        let leaf = ForsNode {
            height: 0,
            index: leaf_index,
        };
        *block = f_block(
            &Address::fors_tree(tree, keypair_index, leaf),
            signature.preimage,
        );
    }
    let mut nodes = [[0; HASH_SIZE_BYTES]; SPHX_FORS_COUNT];
    hashes.hash_blocks(&blocks, &mut nodes);
    for level in 0..SPHX_FORS_HEIGHT {
        let climb = ForsLevel {
            level,
            tree,
            keypair_index,
        };
        climb.fill_parent_blocks(&mut blocks, &nodes, trees, &leaf_indexes);
        hashes.hash_blocks(&blocks, &mut nodes);
    }
    let roots_address = Address::fors_roots(tree, keypair_index);
    hashes.compress_values(&roots_address, nodes.as_flattened())
}

/// One level of the FORS climb.
struct ForsLevel {
    level: u32,
    tree: AddressPrefix,
    keypair_index: u32,
}

impl ForsLevel {
    /// The `H` blocks that compute each tree's node one level up.
    fn fill_parent_blocks(
        &self,
        blocks: &mut [Block; SPHX_FORS_COUNT],
        nodes: &[HashValue; SPHX_FORS_COUNT],
        trees: &[ForsTreeSignature<'_>; SPHX_FORS_COUNT],
        leaf_indexes: &[u32; SPHX_FORS_COUNT],
    ) {
        let parents = blocks.iter_mut().zip(nodes).zip(trees).zip(leaf_indexes);
        for (((block, node), signature), leaf_index) in parents {
            let Some(sibling) = signature.authentication_path.get(self.level as usize) else {
                continue;
            };
            let parent = ForsNode {
                height: self.level + 1,
                index: leaf_index >> (self.level + 1),
            };
            let parent_address = Address::fors_tree(self.tree, self.keypair_index, parent);
            let side = Side::of_index(u64::from(leaf_index >> self.level));
            let (left, right) = ordered_children(node, sibling, side);
            *block = h_block(&parent_address, left, right);
        }
    }
}

/// The forest-wide index of the revealed leaf of each tree:
/// `i * 2**SPHX_FORS_HEIGHT + base_2b(md, a, k)[i]` (FIPS 205, Algorithm 17, line 6).
fn fors_leaf_indexes(message_digest: &[u8; FORS_DIGEST_SIZE_BYTES]) -> [u32; SPHX_FORS_COUNT] {
    let in_tree_indexes = base_2b::<SPHX_FORS_COUNT>(message_digest, SPHX_FORS_HEIGHT);
    let mut leaf_indexes = [0; SPHX_FORS_COUNT];
    for ((leaf_index, in_tree_index), tree_number) in
        leaf_indexes.iter_mut().zip(in_tree_indexes).zip(0_u32..)
    {
        *leaf_index = (tree_number << SPHX_FORS_HEIGHT) + u32::from(in_tree_index);
    }
    leaf_indexes
}
