// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The trees that a stateless signature goes through: ten FORS trees, and for each layer of the hypertree one tree
//! of WOTS-TW keys. They are nearly all the work of a signature: 1.7 million compressions, against 3,000 for the
//! rest.
//!
//! Which leaf of each tree signs follows from the message alone, so no tree waits for another. They are computed
//! first, each with its root and the path of its leaf; `slh_dsa_sign.rs` then puts the signature together.

use alloc::vec;
use alloc::vec::Vec;

use crate::address::AddressPrefix;
use crate::engine::HashValue;
use crate::indexes::base_2b;
use crate::message_digest::StatelessDigestFields;
use crate::params::{
    HASH_SIZE_BYTES, SPHX_FORS_COUNT, SPHX_FORS_HEIGHT, SPHX_LAYER_COUNT, SPHX_XMSS_HEIGHT,
};
use crate::treehash::{
    ForsLeaves, RootAndPath, Tree, WotsTwLeaves, compute_trees, path_from_nodes,
};
use crate::tweakable::TweakableHash;
use crate::wots::WotsTwKeyPair;

/// The trees of one signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StatelessTrees {
    /// The ten FORS trees, in order.
    pub(crate) fors: Vec<RootAndPath>,
    /// The tree of each layer but the last, from the bottom up.
    pub(crate) lower_layers: Vec<RootAndPath>,
    /// The tree at the top, whose root is in the key.
    pub(crate) top: RootAndPath,
}

/// Where the tree at the top comes from. A wrong node in it is seen: what the signature leads to is compared with
/// its root, and its root with that of the key.
#[derive(Clone, Copy)]
pub(crate) enum TopTree<'nodes> {
    ToCompute,
    /// Every node, as the holder of the key keeps them.
    Kept(&'nodes [HashValue]),
    /// What the first computation of this signature took.
    Computed(&'nodes RootAndPath),
}

/// The way of a signature through the hypertree, which its message decides.
#[derive(Clone, Copy)]
pub(crate) struct Route<'route> {
    pub(crate) secret_seed: &'route HashValue,
    pub(crate) fields: &'route StatelessDigestFields,
}

impl Route<'_> {
    /// The key that signs in each layer: the lowest bits of the index of a tree say which leaf signs its root in
    /// the layer above, and the others which tree that leaf is in.
    pub(crate) fn key_pairs(&self) -> impl Iterator<Item = WotsTwKeyPair> {
        let mut tree_index = self.fields.tree_index;
        let mut keypair_index = self.fields.leaf_index;
        (0..SPHX_LAYER_COUNT).map(move |layer| {
            let key_pair = WotsTwKeyPair {
                tree: AddressPrefix {
                    height: layer,
                    index: tree_index,
                },
                keypair_index,
            };
            keypair_index = (tree_index % (1 << SPHX_XMSS_HEIGHT)) as u32;
            tree_index >>= SPHX_XMSS_HEIGHT;
            key_pair
        })
    }

    /// The key of the bottom layer, which signs the FORS key of the same place.
    pub(crate) fn bottom_key_pair(&self) -> WotsTwKeyPair {
        WotsTwKeyPair {
            tree: AddressPrefix {
                height: 0,
                index: self.fields.tree_index,
            },
            keypair_index: self.fields.leaf_index,
        }
    }

    /// The leaf that each FORS tree reveals, counted across the whole forest.
    pub(crate) fn fors_leaf_indexes(&self) -> [u32; SPHX_FORS_COUNT] {
        let mut indexes = [0; SPHX_FORS_COUNT];
        let in_tree_indexes =
            base_2b::<SPHX_FORS_COUNT>(&self.fields.fors_digest, SPHX_FORS_HEIGHT);
        for ((index, in_tree_index), tree_number) in
            indexes.iter_mut().zip(in_tree_indexes).zip(0_u32..)
        {
            *index = (tree_number << SPHX_FORS_HEIGHT) + u32::from(in_tree_index);
        }
        indexes
    }

    /// Every tree of the signature, all computed but the one at the top when it is given.
    pub(crate) fn trees(
        &self,
        hashes: &mut TweakableHash,
        top_tree: TopTree<'_>,
    ) -> StatelessTrees {
        let lower_layer_count = usize::from(SPHX_LAYER_COUNT) - 1;
        let (computed_layer_count, given_top) = match top_tree {
            TopTree::ToCompute => (lower_layer_count + 1, None),
            TopTree::Kept(nodes) => (lower_layer_count, Some(self.top_from_nodes(nodes))),
            TopTree::Computed(top) => (lower_layer_count, Some(top.clone())),
        };
        let key_pairs: Vec<WotsTwKeyPair> = self.key_pairs().take(computed_layer_count).collect();
        let layer_leaves: Vec<WotsTwLeaves<'_>> = key_pairs
            .iter()
            .map(|key_pair| WotsTwLeaves {
                secret_seed: self.secret_seed,
                tree: key_pair.tree,
            })
            .collect();
        let bottom = self.bottom_key_pair();
        let fors_leaves = ForsLeaves {
            secret_seed: self.secret_seed,
            tree: bottom.tree,
            keypair_index: bottom.keypair_index,
        };
        let layer_trees = key_pairs
            .iter()
            .zip(&layer_leaves)
            .map(|(key_pair, source)| Tree {
                source,
                height: SPHX_XMSS_HEIGHT,
                first_leaf_index: 0,
                wanted_leaf: u64::from(key_pair.keypair_index),
            });
        let fors_trees = self.fors_leaf_indexes().map(|leaf_index| Tree {
            source: &fors_leaves,
            height: SPHX_FORS_HEIGHT,
            first_leaf_index: u64::from(leaf_index >> SPHX_FORS_HEIGHT << SPHX_FORS_HEIGHT),
            wanted_leaf: u64::from(leaf_index % (1 << SPHX_FORS_HEIGHT)),
        });
        // The layers first: their chunks are the longest, and the short ones fill the end.
        let trees: Vec<Tree<'_>> = layer_trees.chain(fors_trees).collect();
        let mut lower_layers = compute_trees(hashes, &trees);
        let fors = lower_layers.split_off(computed_layer_count);
        let top = given_top.or_else(|| lower_layers.pop()).unwrap_or_default();
        StatelessTrees {
            fors,
            lower_layers,
            top,
        }
    }

    /// The root of the top tree and the path of the leaf that signs in it, from all its nodes.
    fn top_from_nodes(&self, nodes: &[HashValue]) -> RootAndPath {
        let leaf_index = self
            .key_pairs()
            .last()
            .map_or(0, |key_pair| key_pair.keypair_index);
        let mut path = vec![[0; HASH_SIZE_BYTES]; SPHX_XMSS_HEIGHT as usize];
        path_from_nodes(nodes, u64::from(leaf_index), &mut path);
        RootAndPath {
            root: nodes.last().copied().unwrap_or_default(),
            path,
        }
    }
}
