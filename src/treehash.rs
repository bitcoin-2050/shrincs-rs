// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Balanced trees, for the signer: `xmss_node` (FIPS 205, Algorithm 9), `fors_node` (Algorithm 15) and the
//! balanced case of `fxmss_node`, computed level by level with every level's hashes side by side.
//!
//! A tree falls into subtrees of [`CHUNK_HEIGHT`] levels, computed apart ([`Chunk`]): on several threads with the
//! feature `parallel`. Their roots are the leaves of what is above. So memory stays bounded whatever the height: a
//! balanced FXMSS tree may be 32 levels deep.

use alloc::vec;
use alloc::vec::Vec;

use crate::address::{Address, AddressPrefix, ForsNode};
use crate::engine::{Block, HashValue, MAX_LANES};
use crate::params::{FXMSS_HEIGHT, HASH_SIZE_BYTES, SHA256_BLOCK_SIZE_BYTES};
use crate::secret::wipe_blocks;
use crate::threads::for_each_piece;
use crate::tweakable::{TweakableHash, f_block, h_block};
use crate::wots_keys::{WotsKey, wots_public_keys};

/// The subtrees of WOTS keys computed apart: 32 leaves, a quarter of a millisecond.
const KEYS_CHUNK_HEIGHT: u32 = 5;
/// The subtrees of FORS leaves computed apart: 256 leaves, each three hashes against 570.
const FORS_CHUNK_HEIGHT: u32 = 8;
/// The tallest subtree computed whole.
const CHUNK_HEIGHT: u32 = FORS_CHUNK_HEIGHT;
const _: () = assert!(KEYS_CHUNK_HEIGHT <= CHUNK_HEIGHT);
/// Every node of the tallest chunk: its leaves, then each level up to its root.
const CHUNK_NODES: usize = (2 << CHUNK_HEIGHT) - 1;
/// The tallest tree whose chunk roots are all held at once; a taller one is split into its two halves.
const MAX_HEIGHT_AT_ONCE: u32 = 16;
/// Blocks hashed per batch while building a level.
const BATCH_BLOCKS: usize = 64;

/// The leaves of a tree, and the addresses of its inner nodes.
pub(crate) trait LeafSource: Sync {
    /// The leaves `first_leaf_index`, `first_leaf_index + 1`, … into `leaves`.
    fn leaves(&self, hashes: &mut TweakableHash, first_leaf_index: u64, leaves: &mut [HashValue]);

    /// The address of the node `height` levels above the leaves, at `index` in its
    /// level (counted from the left of the whole tree).
    fn node_address(&self, height: u32, index: u64) -> Address;

    /// The address of the first leaf, when those of the other nodes differ from it by nothing but the height and
    /// the index that end it.
    #[cfg(any(feature = "arm-sha2", feature = "x86-sha-ni"))]
    fn numbered_nodes(&self) -> Option<Address>;

    /// The height of the subtrees computed apart.
    fn chunk_height(&self) -> u32;
}

/// A tree to compute, and the leaf whose path is wanted.
#[derive(Clone, Copy)]
pub(crate) struct Tree<'source> {
    pub(crate) source: &'source dyn LeafSource,
    pub(crate) height: u32,
    /// The leftmost leaf, a multiple of `2**height`.
    pub(crate) first_leaf_index: u64,
    /// The leaf whose path is wanted, counted from the leftmost one.
    pub(crate) wanted_leaf: u64,
}

/// The root of a tree, and the path of a leaf: the sibling of its ancestor at each level.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct RootAndPath {
    pub(crate) root: HashValue,
    pub(crate) path: Vec<HashValue>,
}

/// A subtree computed whole: its root, and the path in it of the wanted leaf if it is there.
struct Chunk {
    root: HashValue,
    path: [HashValue; CHUNK_HEIGHT as usize],
}

impl Tree<'_> {
    fn chunk_height(&self) -> u32 {
        self.source.chunk_height().min(self.height)
    }

    fn chunk_count(&self) -> usize {
        1 << (self.height - self.chunk_height())
    }

    #[expect(
        clippy::cast_possible_truncation,
        reason = "a leaf of a chunk, below 2**8"
    )]
    fn chunk(&self, hashes: &mut TweakableHash, number: usize) -> Chunk {
        let height = self.chunk_height();
        let first_leaf_index = self.first_leaf_index + ((number as u64) << height);
        let mut nodes = [[0; HASH_SIZE_BYTES]; CHUNK_NODES];
        let (nodes, _) = nodes.split_at_mut((2 << height) - 1);
        let (leaves, _) = nodes.split_at_mut(1 << height);
        self.source.leaves(hashes, first_leaf_index, leaves);
        let mut path = [[0; HASH_SIZE_BYTES]; CHUNK_HEIGHT as usize];
        let (path_in_chunk, _) = path.split_at_mut(height as usize);
        let position = Levels {
            source: self.source,
            leaves_height: 0,
            first_leaf_index,
        };
        let leaf_in_chunk = (self.wanted_leaf % (1 << height)) as usize;
        let root = position.climb(hashes, nodes, leaf_in_chunk, path_in_chunk);
        Chunk { root, path }
    }

    /// The levels above the chunks, whose roots are given.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a chunk of a tree computed at once, below 2**16"
    )]
    fn above(
        &self,
        hashes: &mut TweakableHash,
        chunk_roots: Vec<HashValue>,
        path: &mut [HashValue],
    ) -> HashValue {
        let chunk_height = self.chunk_height();
        let mut nodes = chunk_roots;
        nodes.resize(2 * self.chunk_count() - 1, [0; HASH_SIZE_BYTES]);
        let position = Levels {
            source: self.source,
            leaves_height: chunk_height,
            first_leaf_index: self.first_leaf_index,
        };
        position.climb(
            hashes,
            &mut nodes,
            (self.wanted_leaf >> chunk_height) as usize,
            path,
        )
    }
}

/// Where a run of levels stands in its tree.
#[derive(Clone, Copy)]
struct Levels<'source> {
    source: &'source dyn LeafSource,
    /// The height in the tree of the lowest of these levels.
    leaves_height: u32,
    /// The leaf of the tree under the leftmost node.
    first_leaf_index: u64,
}

impl Levels<'_> {
    /// `nodes` begins with one level, and has room for all those above it: computes them, one after the other, up
    /// to the root. `path` receives the sibling of the ancestor of `leaf` at each level.
    fn climb(
        self,
        hashes: &mut TweakableHash,
        nodes: &mut [HashValue],
        leaf: usize,
        path: &mut [HashValue],
    ) -> HashValue {
        let mut level = nodes;
        let mut ancestor = leaf;
        for (sibling, height) in path.iter_mut().zip(self.leaves_height + 1..) {
            let (children, above) = level.split_at_mut(level.len() / 2 + 1);
            if let Some(node) = children.get(ancestor ^ 1) {
                *sibling = *node;
            }
            let (parents, _) = above.split_at_mut(children.len() / 2);
            self.combine(hashes, height, children, parents);
            level = above;
            ancestor /= 2;
        }
        level.first().copied().unwrap_or_default()
    }

    /// The nodes at `height`, from their children.
    fn combine(
        self,
        hashes: &mut TweakableHash,
        height: u32,
        children: &[HashValue],
        parents: &mut [HashValue],
    ) {
        let first_index = self.first_leaf_index >> height;
        #[cfg(any(feature = "arm-sha2", feature = "x86-sha-ni"))]
        if let (Some(nodes_address), Ok(first_index)) =
            (self.source.numbered_nodes(), u32::try_from(first_index))
            && hashes.whole_parents(&nodes_address, [height, first_index], children, parents)
        {
            return;
        }
        let mut blocks = [[0; SHA256_BLOCK_SIZE_BYTES]; BATCH_BLOCKS];
        let (pairs, _) = children.as_chunks::<2>();
        let batches = pairs
            .chunks(BATCH_BLOCKS)
            .zip(parents.chunks_mut(BATCH_BLOCKS));
        for ((batch_pairs, batch_parents), first_in_batch) in
            batches.zip((first_index..).step_by(BATCH_BLOCKS))
        {
            for ((block, [left, right]), index) in
                blocks.iter_mut().zip(batch_pairs).zip(first_in_batch..)
            {
                *block = h_block(&self.source.node_address(height, index), left, right);
            }
            let (batch_blocks, _) = blocks.split_at(batch_parents.len());
            hashes.hash_blocks(batch_blocks, batch_parents);
        }
    }
}

/// Computes `trees`, on as many threads as there are with the feature `parallel`: their chunks do not wait for
/// each other, whatever their tree.
pub(crate) fn compute_trees(hashes: &mut TweakableHash, trees: &[Tree<'_>]) -> Vec<RootAndPath> {
    let mut places = Vec::new();
    let mut chunk_roots = Vec::with_capacity(trees.len());
    let mut results = Vec::with_capacity(trees.len());
    for (tree, tree_number) in trees.iter().zip(0..) {
        places
            .extend((0..tree.chunk_count()).map(|chunk_number| (*tree, tree_number, chunk_number)));
        chunk_roots.push(vec![[0; HASH_SIZE_BYTES]; tree.chunk_count()]);
        results.push(RootAndPath {
            root: [0; HASH_SIZE_BYTES],
            path: vec![[0; HASH_SIZE_BYTES]; tree.height as usize],
        });
    }
    for_each_piece(
        hashes,
        places.len(),
        |hashes, number| {
            places
                .get(number)
                .map(|(tree, _, chunk_number)| tree.chunk(hashes, *chunk_number))
        },
        |number, chunk| {
            let (Some((tree, tree_number, chunk_number)), Some(chunk)) =
                (places.get(number), chunk)
            else {
                return;
            };
            let roots: Option<&mut Vec<HashValue>> = chunk_roots.get_mut(*tree_number);
            if let Some(root) = roots.and_then(|roots| roots.get_mut(*chunk_number)) {
                *root = chunk.root;
            }
            let holds_the_leaf = tree.wanted_leaf >> tree.chunk_height() == *chunk_number as u64;
            if let (true, Some(result)) = (holds_the_leaf, results.get_mut(*tree_number)) {
                for (sibling, node) in result
                    .path
                    .iter_mut()
                    .zip(chunk.path)
                    .take(tree.chunk_height() as usize)
                {
                    *sibling = node;
                }
            }
        },
    );
    for ((tree, roots), result) in trees.iter().zip(chunk_roots).zip(&mut results) {
        let (_, path_above) = result.path.split_at_mut(tree.chunk_height() as usize);
        result.root = tree.above(hashes, roots, path_above);
    }
    results
}

/// The root of `tree` and the path of its leaf, whatever its height.
pub(crate) fn root_and_path(hashes: &mut TweakableHash, tree: Tree<'_>) -> RootAndPath {
    if tree.height <= MAX_HEIGHT_AT_ONCE {
        return compute_trees(hashes, &[tree]).pop().unwrap_or_default();
    }
    let height = tree.height - 1;
    let half_leaves = 1_u64 << height;
    let half = |first_leaf_index| Tree {
        height,
        first_leaf_index,
        wanted_leaf: tree.wanted_leaf % half_leaves,
        ..tree
    };
    let left = root_and_path(hashes, half(tree.first_leaf_index));
    let right = root_and_path(hashes, half(tree.first_leaf_index + half_leaves));
    let parent = tree
        .source
        .node_address(tree.height, tree.first_leaf_index >> tree.height);
    let root = hashes.node_hash(&parent, &left.root, &right.root);
    let (mut path, sibling) = if tree.wanted_leaf < half_leaves {
        (left.path, right.root)
    } else {
        (right.path, left.root)
    };
    path.push(sibling);
    RootAndPath { root, path }
}

/// The root of the subtree of `height` levels whose leftmost leaf is `first_leaf_index`.
pub(crate) fn subtree_root(
    hashes: &mut TweakableHash,
    source: &dyn LeafSource,
    height: u32,
    first_leaf_index: u64,
) -> HashValue {
    let tree = Tree {
        source,
        height,
        first_leaf_index,
        wanted_leaf: 0,
    };
    root_and_path(hashes, tree).root
}

/// `count` leaves from the first one on.
pub(crate) fn all_leaves(
    hashes: &mut TweakableHash,
    source: &dyn LeafSource,
    count: usize,
) -> Vec<HashValue> {
    const LEAVES: usize = 1 << KEYS_CHUNK_HEIGHT;
    let mut all = vec![[0; HASH_SIZE_BYTES]; count];
    for_each_piece(
        hashes,
        count.div_ceil(LEAVES),
        |hashes, number| {
            let first = number * LEAVES;
            let mut leaves = [[0; HASH_SIZE_BYTES]; LEAVES];
            let (wanted, _) = leaves.split_at_mut((count - first).min(LEAVES));
            source.leaves(hashes, first as u64, wanted);
            leaves
        },
        |number, leaves| {
            for (place, leaf) in all.iter_mut().skip(number * LEAVES).zip(leaves) {
                *place = leaf;
            }
        },
    );
    all
}

/// Every node of the balanced tree of `height` levels: its leaves, then each level up to the root, the last one.
pub(crate) fn all_nodes(
    hashes: &mut TweakableHash,
    source: &dyn LeafSource,
    height: u32,
) -> Vec<HashValue> {
    let mut nodes = all_leaves(hashes, source, 1 << height);
    nodes.resize((2 << height) - 1, [0; HASH_SIZE_BYTES]);
    let levels = Levels {
        source,
        leaves_height: 0,
        first_leaf_index: 0,
    };
    let mut unused_path = vec![[0; HASH_SIZE_BYTES]; height as usize];
    levels.climb(hashes, &mut nodes, 0, &mut unused_path);
    nodes
}

/// The path of leaf `leaf_index`, from what [`all_nodes`] gives for a tree of `path.len()` levels.
pub(crate) fn path_from_nodes(nodes: &[HashValue], leaf_index: u64, path: &mut [HashValue]) {
    let mut level = nodes;
    for (sibling, height) in path.iter_mut().zip(0_u32..) {
        let place = usize::try_from((leaf_index >> height) ^ 1).ok();
        if let Some(node) = place.and_then(|place| level.get(place)) {
            *sibling = *node;
        }
        (_, level) = level.split_at(level.len() / 2 + 1);
    }
}

/// The public keys of `key(0)`, `key(1)`, …, four at a time.
pub(crate) fn wots_leaves(
    hashes: &mut TweakableHash,
    secret_seed: &HashValue,
    leaves: &mut [HashValue],
    key: impl Fn(u64) -> WotsKey,
) {
    for (group, first) in leaves
        .chunks_mut(MAX_LANES)
        .zip((0_u64..).step_by(MAX_LANES))
    {
        let mut keys = [key(first); MAX_LANES];
        for (slot, number) in keys.iter_mut().zip(first..) {
            *slot = key(number);
        }
        let (group_keys, _) = keys.split_at(group.len());
        wots_public_keys(hashes, secret_seed, group_keys, group);
    }
}

/// The leaves of an XMSS tree of the hypertree: WOTS-TW public keys.
pub(crate) struct WotsTwLeaves<'key> {
    pub(crate) secret_seed: &'key HashValue,
    pub(crate) tree: AddressPrefix,
}

impl LeafSource for WotsTwLeaves<'_> {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "XMSS leaf indexes are below 2**9 (FIPS 205 tree of height 9)"
    )]
    fn leaves(&self, hashes: &mut TweakableHash, first_leaf_index: u64, leaves: &mut [HashValue]) {
        wots_leaves(hashes, self.secret_seed, leaves, |number| {
            WotsKey::HypertreeLeaf {
                tree: self.tree,
                keypair_index: (first_leaf_index + number) as u32,
            }
        });
    }

    #[expect(
        clippy::cast_possible_truncation,
        reason = "XMSS node indexes are below 2**9 (FIPS 205 tree of height 9)"
    )]
    fn node_address(&self, height: u32, index: u64) -> Address {
        Address::xmss_tree(self.tree, height, index as u32)
    }

    #[cfg(any(feature = "arm-sha2", feature = "x86-sha-ni"))]
    fn numbered_nodes(&self) -> Option<Address> {
        Some(self.node_address(0, 0))
    }

    fn chunk_height(&self) -> u32 {
        KEYS_CHUNK_HEIGHT
    }
}

/// The leaves of a balanced FXMSS tree: WOTS+C public keys at the full depth.
pub(crate) struct WotsCLeaves<'key> {
    pub(crate) secret_seed: &'key HashValue,
    pub(crate) structure: [u8; 2],
    /// `FXMSS_HEIGHT` minus the depth.
    pub(crate) leaf_height: u8,
}

impl LeafSource for WotsCLeaves<'_> {
    fn leaves(&self, hashes: &mut TweakableHash, first_leaf_index: u64, leaves: &mut [HashValue]) {
        wots_leaves(hashes, self.secret_seed, leaves, |number| {
            WotsKey::FxmssLeaf {
                leaf: AddressPrefix {
                    height: self.leaf_height,
                    index: first_leaf_index + number,
                },
                structure: self.structure,
            }
        });
    }

    fn node_address(&self, height: u32, index: u64) -> Address {
        // Lossless: at most `FXMSS_HEIGHT`, since the tree's root sits there.
        let node_height = u32::from(self.leaf_height) + height;
        let height_byte = u8::try_from(node_height).unwrap_or(FXMSS_HEIGHT);
        Address::fxmss_tree(AddressPrefix {
            height: height_byte,
            index,
        })
    }

    #[cfg(any(feature = "arm-sha2", feature = "x86-sha-ni"))]
    fn numbered_nodes(&self) -> Option<Address> {
        // The height and the index of a node open its address.
        None
    }

    fn chunk_height(&self) -> u32 {
        KEYS_CHUNK_HEIGHT
    }
}

/// The leaves of the FORS trees of one key: `F` of each secret preimage, indexed across
/// the whole forest.
pub(crate) struct ForsLeaves<'key> {
    pub(crate) secret_seed: &'key HashValue,
    pub(crate) tree: AddressPrefix,
    pub(crate) keypair_index: u32,
}

impl LeafSource for ForsLeaves<'_> {
    fn leaves(&self, hashes: &mut TweakableHash, first_leaf_index: u64, leaves: &mut [HashValue]) {
        #[cfg(any(feature = "arm-sha2", feature = "x86-sha-ni"))]
        if let Ok(first_index) = u32::try_from(first_leaf_index) {
            let secrets = Address::fors_prf(self.tree, self.keypair_index, 0);
            let nodes = self.node_address(0, 0);
            if hashes.whole_leaves_of_fors(
                self.secret_seed,
                [&secrets, &nodes],
                first_index,
                leaves,
            ) {
                return;
            }
        }
        let mut blocks = [[0; SHA256_BLOCK_SIZE_BYTES]; BATCH_BLOCKS];
        for (batch_start, batch) in (first_leaf_index..)
            .step_by(BATCH_BLOCKS)
            .zip(leaves.chunks_mut(BATCH_BLOCKS))
        {
            let (batch_blocks, _) = blocks.split_at_mut(batch.len());
            self.fill_prf_blocks(batch_blocks, batch_start);
            hashes.hash_blocks(batch_blocks, batch);
            self.fill_preimage_blocks(batch_blocks, batch_start, batch);
            hashes.hash_blocks(batch_blocks, batch);
        }
        wipe_blocks(&mut blocks);
    }

    #[expect(
        clippy::cast_possible_truncation,
        reason = "FORS node indexes are below 10 * 2**13 (forest-wide index of BIP 363)"
    )]
    fn node_address(&self, height: u32, index: u64) -> Address {
        let node = ForsNode {
            height,
            index: index as u32,
        };
        Address::fors_tree(self.tree, self.keypair_index, node)
    }

    #[cfg(any(feature = "arm-sha2", feature = "x86-sha-ni"))]
    fn numbered_nodes(&self) -> Option<Address> {
        Some(self.node_address(0, 0))
    }

    fn chunk_height(&self) -> u32 {
        FORS_CHUNK_HEIGHT
    }
}

impl ForsLeaves<'_> {
    /// `PRF` blocks of the leaves (`fors_sk_gen`): their secret preimages.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "FORS leaf indexes are below 10 * 2**13 (forest-wide index of BIP 363)"
    )]
    fn fill_prf_blocks(&self, blocks: &mut [Block], first_leaf_index: u64) {
        for (block, leaf_index) in blocks.iter_mut().zip(first_leaf_index..) {
            let address = Address::fors_prf(self.tree, self.keypair_index, leaf_index as u32);
            *block = f_block(&address, self.secret_seed);
        }
    }

    /// `F` blocks of the leaves, over the preimages just computed.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "FORS leaf indexes are below 10 * 2**13 (forest-wide index of BIP 363)"
    )]
    fn fill_preimage_blocks(
        &self,
        blocks: &mut [Block],
        first_leaf_index: u64,
        preimages: &[HashValue],
    ) {
        for ((block, preimage), leaf_index) in
            blocks.iter_mut().zip(preimages).zip(first_leaf_index..)
        {
            let leaf = ForsNode {
                height: 0,
                index: leaf_index as u32,
            };
            *block = f_block(
                &Address::fors_tree(self.tree, self.keypair_index, leaf),
                preimage,
            );
        }
    }
}
