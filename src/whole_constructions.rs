// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The constructions that an engine may do whole: each says what it reads, and where its result goes.
//!
//! Built only when the engine of this target does them (`arm_tweakable.rs`, `avx2_tweakable.rs`). Every function
//! answers whether the work was done; when it was not, the caller goes on with the generic code.

use crate::address::{Address, ForsNode};
use crate::engine::{Block, HashValue, MAX_LANES};
use crate::params::{HASH_SIZE_BYTES, SPHX_FORS_COUNT, SPHX_FORS_HEIGHT};
use crate::trees::ForsSignature;
use crate::tweakable::TweakableHash;
use crate::whole_work::Work;
use crate::wots::WotsTwKeyPair;
use crate::wots_keys::WotsKey;

/// What a FORS signature holds of each tree: the secret of a leaf, then one node for each level.
pub(crate) const FORS_TREE_VALUES: usize = SPHX_FORS_HEIGHT as usize + 1;

/// The addresses of a one-time key: those of its first secret and of its first chain, and that of its public key.
#[derive(Debug, Clone, Copy)]
pub(crate) struct KeyAddresses {
    pub(crate) secrets: Address,
    pub(crate) chains: Address,
    pub(crate) public_key: Address,
}

/// The public keys of up to four keys of `chain_count` chains.
pub(crate) struct PublicKeys<'work> {
    pub(crate) secret_seed: &'work HashValue,
    pub(crate) keys: &'work [KeyAddresses],
    pub(crate) chain_count: usize,
    pub(crate) outputs: &'work mut [HashValue],
}

/// The values of a signature: each chain from its secret to its index.
pub(crate) struct SignatureValues<'work> {
    pub(crate) secret_seed: &'work HashValue,
    pub(crate) key: &'work KeyAddresses,
    pub(crate) indexes: &'work [u8],
    pub(crate) values: &'work mut [HashValue],
}

/// The public key that the values of a signature lead to: each chain from its index to its end.
pub(crate) struct KeyFromSignature<'work> {
    pub(crate) chains: &'work Address,
    pub(crate) public_key: &'work Address,
    pub(crate) indexes: &'work [u8],
    pub(crate) values: &'work [HashValue],
    pub(crate) output: &'work mut HashValue,
}

/// The smallest counter whose `H_grind` has digits of the wanted sum, and that hash.
pub(crate) struct Grind<'work> {
    pub(crate) block_of_counter_zero: &'work Block,
    pub(crate) digit_sum: u32,
    pub(crate) found: &'work mut Option<(u16, HashValue)>,
}

/// The FORS leaves from `first_index` on.
pub(crate) struct LeavesOfFors<'work> {
    pub(crate) secret_seed: &'work HashValue,
    pub(crate) secrets: &'work Address,
    pub(crate) nodes: &'work Address,
    pub(crate) first_index: u32,
    pub(crate) leaves: &'work mut [HashValue],
}

/// The nodes at `height` from `first_index` on, from their children.
pub(crate) struct Parents<'work> {
    pub(crate) nodes_address: &'work Address,
    pub(crate) height: u32,
    pub(crate) first_index: u32,
    pub(crate) children: &'work [HashValue],
    pub(crate) outputs: &'work mut [HashValue],
}

/// The FORS public key that a signature leads to: `trees` holds, for each, the secret of the leaf and its path.
pub(crate) struct ForsKeyFromSignature<'work> {
    pub(crate) nodes_address: &'work Address,
    pub(crate) roots_address: &'work Address,
    pub(crate) leaf_indexes: &'work [u32; SPHX_FORS_COUNT],
    pub(crate) trees: &'work [[HashValue; FORS_TREE_VALUES]; SPHX_FORS_COUNT],
    pub(crate) output: &'work mut HashValue,
}

/// From the leaf at `leaf_index` to the root of its tree, one level for each node of `path`. Each hash waits for the
/// one before, so only an engine that is fast on a single hash does it.
#[cfg(target_arch = "aarch64")]
pub(crate) struct Climb<'work> {
    pub(crate) nodes_address: &'work Address,
    pub(crate) leaf_index: u32,
    pub(crate) path: &'work [HashValue],
    pub(crate) node: &'work mut HashValue,
}

/// A construction, for an engine that does it whole.
pub(crate) enum Construction<'work> {
    PublicKeys(PublicKeys<'work>),
    SignatureValues(SignatureValues<'work>),
    KeyFromSignature(KeyFromSignature<'work>),
    Grind(Grind<'work>),
    LeavesOfFors(LeavesOfFors<'work>),
    Parents(Parents<'work>),
    ForsKeyFromSignature(ForsKeyFromSignature<'work>),
    #[cfg(target_arch = "aarch64")]
    Climb(Climb<'work>),
}

impl KeyAddresses {
    fn of_key(key: WotsKey) -> KeyAddresses {
        KeyAddresses {
            secrets: key.prf_address(),
            chains: key.hash_address(),
            public_key: key.public_key_address(),
        }
    }
}

impl TweakableHash {
    fn constructs(&mut self, construction: Construction<'_>) -> bool {
        self.does_whole(Work::Construction(construction))
    }

    /// `wots_public_keys`.
    pub(crate) fn whole_public_keys(
        &mut self,
        secret_seed: &HashValue,
        keys: &[WotsKey],
        outputs: &mut [HashValue],
    ) -> bool {
        let Some(first_key) = keys.first() else {
            return false;
        };
        let mut addresses = [KeyAddresses::of_key(*first_key); MAX_LANES];
        for (address, key) in addresses.iter_mut().zip(keys) {
            *address = KeyAddresses::of_key(*key);
        }
        let (addresses, _) = addresses.split_at(keys.len().min(MAX_LANES));
        self.constructs(Construction::PublicKeys(PublicKeys {
            secret_seed,
            keys: addresses,
            chain_count: first_key.chain_count(),
            outputs,
        }))
    }

    /// `wots_sign_chains`.
    pub(crate) fn whole_signature_values(
        &mut self,
        secret_seed: &HashValue,
        key: WotsKey,
        indexes: &[u8],
        values: &mut [HashValue],
    ) -> bool {
        self.constructs(Construction::SignatureValues(SignatureValues {
            secret_seed,
            key: &KeyAddresses::of_key(key),
            indexes,
            values,
        }))
    }

    /// The search of `grind_counter`: `found` stays `None` when no counter is good.
    pub(crate) fn whole_grind(
        &mut self,
        block_of_counter_zero: &Block,
        digit_sum: u32,
        found: &mut Option<(u16, HashValue)>,
    ) -> bool {
        self.constructs(Construction::Grind(Grind {
            block_of_counter_zero,
            digit_sum,
            found,
        }))
    }

    /// The FORS leaves from `first_index` on.
    pub(crate) fn whole_leaves_of_fors(
        &mut self,
        secret_seed: &HashValue,
        [secrets, nodes]: [&Address; 2],
        first_index: u32,
        leaves: &mut [HashValue],
    ) -> bool {
        self.constructs(Construction::LeavesOfFors(LeavesOfFors {
            secret_seed,
            secrets,
            nodes,
            first_index,
            leaves,
        }))
    }

    /// The nodes at `height` from `first_index` on.
    pub(crate) fn whole_parents(
        &mut self,
        nodes_address: &Address,
        [height, first_index]: [u32; 2],
        children: &[HashValue],
        outputs: &mut [HashValue],
    ) -> bool {
        self.constructs(Construction::Parents(Parents {
            nodes_address,
            height,
            first_index,
            children,
            outputs,
        }))
    }

    /// `wots_tw_pubkey_from_sig` or `wots_c_pubkey_from_sig`, after the indexes of the chains.
    pub(crate) fn whole_key_from_signature(
        &mut self,
        [chains, public_key]: [&Address; 2],
        indexes: &[u8],
        values: &[HashValue],
    ) -> Option<HashValue> {
        let mut output = [0; HASH_SIZE_BYTES];
        let work = Construction::KeyFromSignature(KeyFromSignature {
            chains,
            public_key,
            indexes,
            values,
            output: &mut output,
        });
        self.constructs(work).then_some(output)
    }

    /// `fors_pubkey_from_sig`, after the indexes of the leaves.
    pub(crate) fn whole_fors_key_from_signature(
        &mut self,
        signature: &ForsSignature<'_>,
        leaf_indexes: &[u32; SPHX_FORS_COUNT],
        key_pair: WotsTwKeyPair,
    ) -> Option<HashValue> {
        let WotsTwKeyPair {
            tree,
            keypair_index,
        } = key_pair;
        let (values, _) = signature.bytes.as_chunks::<HASH_SIZE_BYTES>();
        let (trees, _) = values.as_chunks::<FORS_TREE_VALUES>();
        let first_leaf = ForsNode {
            height: 0,
            index: 0,
        };
        let mut output = [0; HASH_SIZE_BYTES];
        let work = Construction::ForsKeyFromSignature(ForsKeyFromSignature {
            nodes_address: &Address::fors_tree(tree, keypair_index, first_leaf),
            roots_address: &Address::fors_roots(tree, keypair_index),
            leaf_indexes,
            trees: trees.try_into().ok()?,
            output: &mut output,
        });
        self.constructs(work).then_some(output)
    }

    /// From a leaf to the root of its tree, whose nodes have the address of `first_leaf` but for the height and the
    /// index that end it.
    #[cfg(target_arch = "aarch64")]
    pub(crate) fn whole_climb(
        &mut self,
        first_leaf: &Address,
        leaf_index: u32,
        leaf: &HashValue,
        path: &[HashValue],
    ) -> Option<HashValue> {
        let mut node = *leaf;
        let work = Construction::Climb(Climb {
            nodes_address: first_leaf,
            leaf_index,
            path,
            node: &mut node,
        });
        self.constructs(work).then_some(node)
    }

    /// Eight hashes at once do not help one climb: it stays with the generic code.
    #[cfg(not(target_arch = "aarch64"))]
    #[expect(
        clippy::unused_self,
        reason = "the same function as on the other engine"
    )]
    pub(crate) fn whole_climb(
        &mut self,
        _first_leaf: &Address,
        _leaf_index: u32,
        _leaf: &HashValue,
        _path: &[HashValue],
    ) -> Option<HashValue> {
        None
    }
}
