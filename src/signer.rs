// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! A key that keeps its trees, to sign often.

use std::fmt;

use crate::address::AddressPrefix;
use crate::engine::{HashEngine, Sha256Engine};
use crate::fxmss_sign::FxmssNodes;
use crate::keys::{KeyError, SecretKey};
use crate::params::{HASH_SIZE_BYTES, SPHX_LAYER_COUNT, SPHX_XMSS_HEIGHT};
use crate::secret::scrub_stack;
use crate::sign::{
    KeptNodes, SignError, SigningKey, sign_stateful_unscrubbed, sign_stateless_unscrubbed,
};
use crate::signature_writer::Signature;
use crate::state::{StateRecord, StateReservation};
use crate::treehash::{WotsTwLeaves, all_nodes};
use crate::tweakable::TweakableHash;

/// A secret key with the nodes of its two trees, for a program that signs often: a signature with a state then
/// takes microseconds, where [`sign_stateful`](crate::sign_stateful) makes the whole tree again each time.
///
/// Making it costs what making the key costs, and checks the key: it is refused if its trees do not have the roots
/// that it says. It keeps 24 KiB on the heap for a key of 256 signatures, and 2 MiB at most. None of these nodes
/// is a secret, and a signature is given only once it leads to the root of the key: a node that has changed in
/// memory is seen.
///
/// ```
/// use bitcoin2050_shrincs::{FxmssStructure, Signer, TreeShape, generate_keys, verify};
///
/// // 48 bytes from the random generator of your system. This seed is for the example alone.
/// let seed = [7; 48];
/// let structure = FxmssStructure::new(TreeShape::Unbalanced, 3)?;
/// let signer = Signer::new(generate_keys(&seed, structure))?;
///
/// let mut record = signer.new_state_record();
/// let reservation = record.reserve(signer.secret_key())?;
/// // Store `record.to_bytes()` here, before you sign.
/// let signature = signer.sign_stateful(b"message", b"", reservation)?;
///
/// let public_key = signer.secret_key().public_key().to_bytes();
/// verify(b"message", signature.as_bytes(), b"", &public_key)?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct Signer {
    engine: Sha256Engine,
    secret_key: SecretKey,
    nodes: KeptNodes,
}

impl fmt::Debug for Signer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Signer(..)")
    }
}

impl Signer {
    /// Computes the trees of `secret_key`, with the fastest engine.
    ///
    /// # Errors
    ///
    /// [`KeyError::Inconsistent`] when the key is not the one its seed and structure give.
    pub fn new(secret_key: SecretKey) -> Result<Signer, KeyError> {
        Signer::with_engine(Sha256Engine::fastest(), secret_key)
    }

    /// [`Signer::new`] with a chosen engine, which then signs too.
    ///
    /// # Errors
    ///
    /// [`KeyError::Inconsistent`] when the key is not the one its seed and structure give.
    pub fn with_engine(engine: Sha256Engine, secret_key: SecretKey) -> Result<Signer, KeyError> {
        let nodes = nodes_of(engine, &secret_key);
        scrub_stack();
        let is_consistent = match &nodes.stateful {
            Some(stateful) => {
                nodes.top.last() == Some(&secret_key.stateless_root)
                    && stateful.root() == secret_key.stateful_root
            }
            None => secret_key.is_consistent(engine),
        };
        if !is_consistent {
            return Err(KeyError::Inconsistent);
        }
        Ok(Signer {
            engine,
            secret_key,
            nodes,
        })
    }

    fn signing_key(&self) -> SigningKey<'_> {
        SigningKey {
            engine: self.engine,
            secret_key: &self.secret_key,
            kept_nodes: Some(&self.nodes),
        }
    }

    /// The key, as it was given.
    #[must_use]
    pub fn secret_key(&self) -> &SecretKey {
        &self.secret_key
    }

    /// The record of a key that has never signed: [`StateRecord::new`], without checking the key again. Create it
    /// once, with the key, and store it before the first signature: a second record for the same key would use its
    /// leaves again.
    #[must_use]
    pub fn new_state_record(&self) -> StateRecord {
        StateRecord::of_checked_key(&self.secret_key)
    }

    /// [`sign_stateful`](crate::sign_stateful), with the tree that is kept. The same bytes come out.
    ///
    /// # Errors
    ///
    /// Those of [`sign_stateful`](crate::sign_stateful).
    pub fn sign_stateful(
        &self,
        message: &[u8],
        context: &[u8],
        reservation: StateReservation,
    ) -> Result<Signature, SignError> {
        let signature = sign_stateful_unscrubbed(self.signing_key(), message, context, reservation);
        scrub_stack();
        signature
    }

    /// [`sign_stateless`](crate::sign_stateless), with the tree that is kept: a tenth less work. The same bytes come
    /// out.
    ///
    /// # Errors
    ///
    /// Those of [`sign_stateless`](crate::sign_stateless).
    pub fn sign_stateless(
        &self,
        message: &[u8],
        context: &[u8],
        additional_randomness: Option<&[u8; HASH_SIZE_BYTES]>,
    ) -> Result<Signature, SignError> {
        let signature =
            sign_stateless_unscrubbed(self.signing_key(), message, context, additional_randomness);
        scrub_stack();
        signature
    }
}

/// Every node of the two trees of a key. Never inlined, so that the stack it used is below its caller's.
#[inline(never)]
fn nodes_of(engine: Sha256Engine, secret_key: &SecretKey) -> KeptNodes {
    let mut hashes = TweakableHash::new(HashEngine::new(engine), &secret_key.public_seed);
    let secret_seed = secret_key.secret_seed();
    let top_leaves = WotsTwLeaves {
        secret_seed,
        tree: AddressPrefix {
            height: SPHX_LAYER_COUNT - 1,
            index: 0,
        },
    };
    KeptNodes {
        top: all_nodes(&mut hashes, &top_leaves, SPHX_XMSS_HEIGHT),
        stateful: FxmssNodes::compute(&mut hashes, secret_seed, secret_key.structure),
    }
}

#[cfg(test)]
mod tests {
    use super::Signer;
    use crate::engine::HashValue;
    use crate::fxmss_sign::FxmssNodes;
    use crate::keys::{FxmssStructure, TreeShape, generate_keys};
    use crate::sign::SignError;
    use crate::state::StateRecord;
    use crate::verify::verify;

    fn signer(shape: TreeShape, depth: u8) -> Signer {
        let structure = FxmssStructure::new(shape, depth).unwrap();
        Signer::new(generate_keys(&[0x33; 48], structure)).unwrap()
    }

    fn stateful_nodes(signer: &mut Signer) -> Vec<&mut HashValue> {
        match signer.nodes.stateful.as_mut().unwrap() {
            FxmssNodes::Unbalanced {
                right_leaves,
                spine,
                ..
            } => right_leaves.iter_mut().chain(spine).collect(),
            FxmssNodes::Balanced { nodes, .. } => nodes.iter_mut().collect(),
        }
    }

    /// Every leaf of a tree signs, with one node changed. The refusals are counted; a signature that is given is good.
    fn refusals_with_a_changed_node(signer: &Signer, node: usize) -> u64 {
        let public_key = signer.secret_key().public_key().to_bytes();
        let mut record = StateRecord::of_checked_key(signer.secret_key());
        let mut refusals = 0;
        for leaf in 0..signer.secret_key().structure().signature_budget() {
            let place = record.reserve(signer.secret_key()).unwrap();
            match signer.sign_stateful(b"a message", b"", place) {
                Ok(signature) => {
                    let verdict = verify(b"a message", signature.as_bytes(), b"", &public_key);
                    assert!(verdict.is_ok(), "node {node}, leaf {leaf}");
                }
                Err(refusal) => {
                    assert_eq!(refusal, SignError::InconsistentSecretKey);
                    refusals += 1;
                }
            }
        }
        refusals
    }

    /// A bit changed in each node of the stateful tree in turn: a leaf that does not read the node signs as before, and
    /// one that does gives nothing.
    #[test]
    fn breaking_a_changed_node_of_the_stateful_tree_never_gives_a_wrong_signature() {
        for (shape, depth) in [(TreeShape::Unbalanced, 4), (TreeShape::Balanced, 3)] {
            let mut signer = signer(shape, depth);
            let mut refusals = 0;
            for node in 0..stateful_nodes(&mut signer).len() {
                stateful_nodes(&mut signer)[node][node % 16] ^= 4;
                refusals += refusals_with_a_changed_node(&signer, node);
                stateful_nodes(&mut signer)[node][node % 16] ^= 4;
            }
            let budget = signer.secret_key().structure().signature_budget();
            assert!(refusals > budget, "{shape:?}: {refusals}");
        }
    }

    /// The same for the top tree, on the way of one signature without a state: it reads one node at each of the nine
    /// levels, and the root, which is compared with that of the key.
    #[test]
    fn breaking_a_changed_node_of_the_top_tree_never_gives_a_wrong_signature() {
        const PATH_BYTES: usize = 9 * 16;
        let mut signer = signer(TreeShape::Unbalanced, 1);
        let expected = signer.sign_stateless(b"a message", b"", None).unwrap();
        let (_, path) = expected
            .as_bytes()
            .split_last_chunk::<PATH_BYTES>()
            .unwrap();
        let root = signer.nodes.top.len() - 1;
        let is_in_the_path = |node: &usize| {
            let (values, _) = path.as_chunks::<16>();
            values.contains(&signer.nodes.top[*node])
        };
        let nodes_read: Vec<usize> = (0..root).filter(is_in_the_path).chain([root]).collect();
        assert_eq!(nodes_read.len(), 10);
        for node in nodes_read {
            signer.nodes.top[node][node % 16] ^= 0x80;
            let refused = signer.sign_stateless(b"a message", b"", None);
            signer.nodes.top[node][node % 16] ^= 0x80;
            let is_refused = matches!(
                refused,
                Err(SignError::ComputationFault | SignError::InconsistentSecretKey)
            );
            assert!(is_refused, "node {node}");
        }
        assert_eq!(signer.sign_stateless(b"a message", b"", None), Ok(expected));
    }
}
