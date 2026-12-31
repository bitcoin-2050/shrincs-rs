// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The stateless path of the signer: `fors_sign`, `xmss_sign` and `hypertree_sign`
//! (FIPS 205, Algorithms 16, 10 and 12), writing straight into the signature from the trees that it goes through
//! (`stateless_trees.rs`).
//!
//! Each part is checked against its tree before the next one signs its root: the FORS values lead to the roots of
//! their trees, and the values of a layer to the root of its tree.

use crate::address::Address;
use crate::engine::HashValue;
use crate::hash_values::joined_values;
use crate::indexes::wots_tw_message_to_indexes;
use crate::params::{
    FORS_ROOTS_SIZE_BYTES, HASH_SIZE_BYTES, SPHX_FORS_COUNT, SPHX_FORS_HEIGHT, SPHX_XMSS_HEIGHT,
    WOTS_TW_CHAIN_COUNT,
};
use crate::signature_writer::SignatureFields;
use crate::stateless_trees::{Route, StatelessTrees};
use crate::treehash::RootAndPath;
use crate::trees::{ForsSignature, fors_public_key_from_signature, xmss_root_from_leaf};
use crate::tweakable::TweakableHash;
use crate::wots::{WotsTwKeyPair, wots_tw_public_key_from_signature};
use crate::wots_keys::{WotsKey, wots_sign_chains};

/// A part of a signature does not lead to the root of its tree: the computation went wrong, and nothing of it is
/// given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WrongRoot;

/// `fors_sign` then `hypertree_sign`: the FORS signature and the five XMSS signatures, after the randomizer the
/// caller has written.
pub(crate) fn write_fors_and_hypertree(
    hashes: &mut TweakableHash,
    route: &Route<'_>,
    trees: &StatelessTrees,
    signature: &mut impl SignatureFields,
) -> Result<(), WrongRoot> {
    let mut message = write_fors(hashes, route, &trees.fors, signature)?;
    let layer_trees = trees.lower_layers.iter().chain([&trees.top]);
    for (key_pair, tree) in route.key_pairs().zip(layer_trees) {
        let layer = LayerSigner {
            secret_seed: route.secret_seed,
            key_pair,
            tree,
        };
        message = layer.write(hashes, &message, signature)?;
    }
    Ok(())
}

/// `fors_sign`: for each tree, the preimage of the selected leaf and its path. Returns the FORS public key.
fn write_fors(
    hashes: &mut TweakableHash,
    route: &Route<'_>,
    trees: &[RootAndPath],
    signature: &mut impl SignatureFields,
) -> Result<HashValue, WrongRoot> {
    let WotsTwKeyPair {
        tree,
        keypair_index,
    } = route.bottom_key_pair();
    let mut roots = [[0; HASH_SIZE_BYTES]; SPHX_FORS_COUNT];
    let mut values = [[[0; HASH_SIZE_BYTES]; SPHX_FORS_HEIGHT as usize + 1]; SPHX_FORS_COUNT];
    let places = values.iter_mut().zip(&mut roots);
    for (((tree_values, root), fors_tree), leaf_index) in
        places.zip(trees).zip(route.fors_leaf_indexes())
    {
        let prf_address = Address::fors_prf(tree, keypair_index, leaf_index);
        let preimage = hashes.chain_hash(&prf_address, route.secret_seed);
        for (place, value) in tree_values
            .iter_mut()
            .zip([&preimage].into_iter().chain(&fors_tree.path))
        {
            *place = *value;
        }
        *root = fors_tree.root;
    }
    signature.write_values(values.as_flattened());
    let roots: [u8; FORS_ROOTS_SIZE_BYTES] = joined_values(&roots);
    let public_key = hashes.compress_values(&Address::fors_roots(tree, keypair_index), &roots);
    let fors_signature = ForsSignature {
        bytes: values.as_flattened().as_flattened(),
    };
    let from_signature = fors_public_key_from_signature(
        hashes,
        &fors_signature,
        &route.fields.fors_digest,
        tree,
        keypair_index,
    );
    if from_signature != public_key {
        return Err(WrongRoot);
    }
    Ok(public_key)
}

/// The key that signs in one layer, and its tree.
struct LayerSigner<'layer> {
    secret_seed: &'layer HashValue,
    key_pair: WotsTwKeyPair,
    tree: &'layer RootAndPath,
}

impl LayerSigner<'_> {
    /// `xmss_sign`: the values of the key that signs `message`, and the path of its leaf in the tree, whose root it
    /// returns.
    fn write(
        &self,
        hashes: &mut TweakableHash,
        message: &HashValue,
        signature: &mut impl SignatureFields,
    ) -> Result<HashValue, WrongRoot> {
        let WotsTwKeyPair {
            tree,
            keypair_index,
        } = self.key_pair;
        let key = WotsKey::HypertreeLeaf {
            tree,
            keypair_index,
        };
        let indexes = wots_tw_message_to_indexes(message);
        let mut chain_values = [[0; HASH_SIZE_BYTES]; WOTS_TW_CHAIN_COUNT];
        wots_sign_chains(hashes, self.secret_seed, key, &indexes, &mut chain_values);
        let mut path = [[0; HASH_SIZE_BYTES]; SPHX_XMSS_HEIGHT as usize];
        for (place, node) in path.iter_mut().zip(&self.tree.path) {
            *place = *node;
        }
        signature.write_values(&chain_values);
        signature.write_values(&path);
        let public_key =
            wots_tw_public_key_from_signature(hashes, &chain_values, message, self.key_pair);
        let root = xmss_root_from_leaf(hashes, public_key, keypair_index, tree, &path);
        if root != self.tree.root {
            return Err(WrongRoot);
        }
        Ok(root)
    }
}

#[cfg(test)]
mod tests {
    use super::{LayerSigner, WrongRoot, wots_tw_public_key_from_signature, xmss_root_from_leaf};
    use crate::address::AddressPrefix;
    use crate::engine::{HashEngine, HashValue, Sha256Engine};
    use crate::keys::{FxmssStructure, SecretKey, TreeShape, generate_keys};
    use crate::message_digest::{
        BoundMessage, Context, DigestKey, StatelessDigestFields, split_stateless_digest,
        stateless_message_digest,
    };
    use crate::params::{
        HYPERTREE_SIGNATURE_SIZE_BYTES, SPHX_LAYER_COUNT, SPHX_XMSS_HEIGHT,
        SPHX_XMSS_SIGNATURE_SIZE_BYTES, WOTS_TW_CHAINS_SIZE_BYTES,
    };
    use crate::sign::sign_stateless;
    use crate::signature::{SignatureView, StatelessSignature, decode_signature};
    use crate::signature_writer::{SignatureComparison, SignatureFields, SignatureWriter};
    use crate::treehash::{RootAndPath, Tree, WotsTwLeaves, root_and_path};
    use crate::trees::fors_public_key_from_signature;
    use crate::tweakable::TweakableHash;
    use crate::verify::{VerifyError, verify};
    use crate::wots::WotsTwKeyPair;

    /// The root of the tree of `key_pair`, and the path of its leaf.
    fn tree_of(
        hashes: &mut TweakableHash,
        secret_seed: &HashValue,
        key_pair: WotsTwKeyPair,
    ) -> RootAndPath {
        let tree = Tree {
            source: &WotsTwLeaves {
                secret_seed,
                tree: key_pair.tree,
            },
            height: SPHX_XMSS_HEIGHT,
            first_leaf_index: 0,
            wanted_leaf: u64::from(key_pair.keypair_index),
        };
        root_and_path(hashes, tree)
    }

    /// The signature of one layer, its tree computed for it alone, and its root.
    fn write_xmss_signature(
        hashes: &mut TweakableHash,
        secret_seed: &HashValue,
        message: &HashValue,
        key_pair: WotsTwKeyPair,
        signature: &mut impl SignatureFields,
    ) -> HashValue {
        let layer = LayerSigner {
            secret_seed,
            key_pair,
            tree: &tree_of(hashes, secret_seed, key_pair),
        };
        layer.write(hashes, message, signature).unwrap()
    }

    /// The layer above signs the root that it is given: a wrong one would make a one-time key sign twice.
    #[test]
    fn breaking_a_layer_that_does_not_lead_to_the_root_of_its_tree_is_refused() {
        let secret_seed = [0x2a; 16];
        let engine = HashEngine::new(Sha256Engine::fastest());
        let mut hashes = TweakableHash::new(engine, &[0x51; 16]);
        let key_pair = WotsTwKeyPair {
            tree: AddressPrefix {
                height: 1,
                index: 7,
            },
            keypair_index: 3,
        };
        let mut wrong_root = tree_of(&mut hashes, &secret_seed, key_pair);
        wrong_root.root[0] ^= 1;
        let mut wrong_path = tree_of(&mut hashes, &secret_seed, key_pair);
        wrong_path.path[0][15] ^= 1;
        for tree in [&wrong_root, &wrong_path] {
            let layer = LayerSigner {
                secret_seed: &secret_seed,
                key_pair,
                tree,
            };
            let written = layer.write(&mut hashes, &[0x77; 16], &mut SignatureWriter::new());
            assert_eq!(written, Err(WrongRoot));
        }
    }

    /// What a verifier computes from a stateless signature of the empty message: the digest fields and
    /// the FORS key.
    fn stateless_fields(
        hashes: &mut TweakableHash,
        secret_key: &SecretKey,
        signature: &StatelessSignature<'_>,
    ) -> (StatelessDigestFields, HashValue) {
        let context = Context::new(b"").unwrap();
        let bound = BoundMessage::new(context, &secret_key.stateful_root, b"");
        let digest_key = DigestKey {
            randomizer: signature.randomizer,
            public_seed: &secret_key.public_seed,
            root: &secret_key.stateless_root,
        };
        let digest = stateless_message_digest(hashes.hashing(), &digest_key, &bound);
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
        (fields, fors_public_key)
    }

    /// The signature of one layer when the last node of its path comes out wrong, and the root that
    /// follows from it.
    fn with_a_wrong_node(
        hashes: &mut TweakableHash,
        layer_signature: &[u8],
        message: &HashValue,
        key_pair: WotsTwKeyPair,
    ) -> (Vec<u8>, HashValue) {
        let mut faulted = layer_signature.to_vec();
        *faulted.last_mut().unwrap() ^= 1;
        let (values, _) = faulted.as_chunks::<16>();
        let (chain_values, path) = values.split_first_chunk().unwrap();
        let wots_public_key =
            wots_tw_public_key_from_signature(hashes, chain_values, message, key_pair);
        let root = xmss_root_from_leaf(
            hashes,
            wots_public_key,
            key_pair.keypair_index,
            key_pair.tree,
            path.try_into().unwrap(),
        );
        (faulted, root)
    }

    /// The signature the signer gives when one node of the tree of `faulted_layer` comes out wrong: the
    /// wrong node is in the path, and the layers above sign the root that follows from it.
    fn with_a_faulted_layer(correct: &[u8], secret_key: &SecretKey, faulted_layer: u8) -> Vec<u8> {
        let engine = HashEngine::new(Sha256Engine::fastest());
        let mut hashes = TweakableHash::new(engine, &secret_key.public_seed);
        let Ok(SignatureView::Stateless(view)) = decode_signature(correct) else {
            panic!("the correct signature is a stateless one");
        };
        let (fields, mut message) = stateless_fields(&mut hashes, secret_key, &view);
        let before_the_hypertree = correct.len() - HYPERTREE_SIGNATURE_SIZE_BYTES;
        let mut signature = correct[..before_the_hypertree].to_vec();
        let mut tree_index = fields.tree_index;
        let mut leaf_index = fields.leaf_index;
        for layer in 0..SPHX_LAYER_COUNT {
            let key_pair = WotsTwKeyPair {
                tree: AddressPrefix {
                    height: layer,
                    index: tree_index,
                },
                keypair_index: leaf_index,
            };
            let mut writer = SignatureWriter::new();
            let secret_seed = secret_key.secret_seed();
            let root =
                write_xmss_signature(&mut hashes, secret_seed, &message, key_pair, &mut writer);
            let layer_signature = writer.finish();
            if layer == faulted_layer {
                let (faulted, faulted_root) =
                    with_a_wrong_node(&mut hashes, layer_signature.as_bytes(), &message, key_pair);
                signature.extend(faulted);
                message = faulted_root;
            } else {
                signature.extend(layer_signature.as_bytes());
                message = root;
            }
            leaf_index = u32::try_from(tree_index % (1 << SPHX_XMSS_HEIGHT)).unwrap();
            tree_index >>= SPHX_XMSS_HEIGHT;
        }
        signature
    }

    /// Why a stateless signature is computed twice (BIP 363, "Computation Faults"): with a fault in any
    /// layer but the last, the signature verifies, while the one-time key above has signed two different roots.
    /// In the last layer, the root is the key's, and the verifier sees the fault. The second computation
    /// sees it in all of them.
    #[test]
    fn derived_a_fault_in_a_layer_gives_a_signature_that_still_verifies() {
        let structure = FxmssStructure::new(TreeShape::Unbalanced, 1).unwrap();
        let secret_key = generate_keys(&[0x2a; 48], structure);
        let public_key = secret_key.public_key().to_bytes();
        let correct = sign_stateless(b"", b"", &secret_key, None).unwrap();
        let hypertree_offset = correct.as_bytes().len() - HYPERTREE_SIGNATURE_SIZE_BYTES;
        for layer in 0..SPHX_LAYER_COUNT {
            let faulted = with_a_faulted_layer(correct.as_bytes(), &secret_key, layer);
            let mut first = SignatureWriter::new();
            first.write(&faulted);
            let first = first.finish();
            let mut second = SignatureComparison::with(&first);
            second.write(correct.as_bytes());
            assert!(!second.is_the_same(), "layer {layer}");
            let verdict = verify(b"", &faulted, b"", &public_key);
            if layer == SPHX_LAYER_COUNT - 1 {
                assert_eq!(verdict, Err(VerifyError::StatelessRootMismatch));
                continue;
            }
            assert!(verdict.is_ok(), "layer {layer}: {verdict:?}");
            let next_layer =
                hypertree_offset + (usize::from(layer) + 1) * SPHX_XMSS_SIGNATURE_SIZE_BYTES;
            let chain_values = next_layer..next_layer + WOTS_TW_CHAINS_SIZE_BYTES;
            assert_ne!(
                faulted[chain_values.clone()],
                correct.as_bytes()[chain_values]
            );
        }
    }
}
