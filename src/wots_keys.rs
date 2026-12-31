// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The signer's side of WOTS-TW and WOTS+C: public keys (`wots_tw_pubkey_gen`,
//! `wots_c_pubkey_gen`) and signatures (`wots_tw_sign`, `wots_c_sign`), for up to four
//! keys at once, their chains walked side by side.
//!
//! The secret preimages and every chain value below a signed index are secrets: the
//! buffers that held them are wiped before returning.

use crate::address::{Address, AddressPrefix};
use crate::chains::{ChainWalk, MAX_WALKED_CHAINS, ONE_KEY_CHAINS, Secrecy, walk_chains};
use crate::engine::{HashValue, MAX_LANES};
use crate::params::{
    HASH_SIZE_BYTES, SHA256_BLOCK_SIZE_BYTES, WOTS_C_CHAIN_COUNT, WOTS_TW_CHAIN_COUNT,
    WOTS_TW_CHAIN_LAST_INDEX,
};
use crate::secret::wipe_blocks;
use crate::tweakable::{TweakableHash, f_block};

/// The position of one WOTS key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WotsKey {
    /// A WOTS-TW key of the hypertree: its XMSS tree and leaf.
    HypertreeLeaf {
        tree: AddressPrefix,
        keypair_index: u32,
    },
    /// A WOTS+C leaf of the FXMSS tree, bound to the tree structure by its `PRF`.
    FxmssLeaf {
        leaf: AddressPrefix,
        structure: [u8; 2],
    },
}

impl WotsKey {
    /// Chains of the key: 35 (WOTS-TW) or 32 (WOTS+C).
    pub(crate) fn chain_count(self) -> usize {
        match self {
            WotsKey::HypertreeLeaf { .. } => WOTS_TW_CHAIN_COUNT,
            WotsKey::FxmssLeaf { .. } => WOTS_C_CHAIN_COUNT,
        }
    }

    /// `WotsTwPrf` or `WotsCPrf`, chain 0.
    pub(crate) fn prf_address(self) -> Address {
        match self {
            WotsKey::HypertreeLeaf {
                tree,
                keypair_index,
            } => Address::wots_tw_prf(tree, keypair_index, 0),
            WotsKey::FxmssLeaf { leaf, structure } => Address::wots_c_prf(leaf, structure, 0),
        }
    }

    /// `WotsTwHash` or `WotsCHash`, chain 0.
    pub(crate) fn hash_address(self) -> Address {
        match self {
            WotsKey::HypertreeLeaf {
                tree,
                keypair_index,
            } => Address::wots_tw_hash(tree, keypair_index, 0),
            WotsKey::FxmssLeaf { leaf, .. } => Address::wots_c_hash(leaf, 0),
        }
    }

    /// `WotsTwPk` or `WotsCPk`.
    pub(crate) fn public_key_address(self) -> Address {
        match self {
            WotsKey::HypertreeLeaf {
                tree,
                keypair_index,
            } => Address::wots_tw_public_key(tree, keypair_index),
            WotsKey::FxmssLeaf { leaf, .. } => Address::wots_c_public_key(leaf),
        }
    }
}

/// The public keys of up to four keys of one scheme, in order.
pub(crate) fn wots_public_keys(
    hashes: &mut TweakableHash,
    secret_seed: &HashValue,
    keys: &[WotsKey],
    public_keys: &mut [HashValue],
) {
    let Some(first_key) = keys.first() else {
        return;
    };
    let chains_per_key = first_key.chain_count();
    #[cfg(any(feature = "arm-sha2", feature = "x86-sha-ni"))]
    if hashes.whole_public_keys(secret_seed, keys, public_keys) {
        return;
    }
    let chain_total = (keys.len().min(MAX_LANES) * chains_per_key).min(MAX_WALKED_CHAINS);
    let mut values = [[0; HASH_SIZE_BYTES]; MAX_WALKED_CHAINS];
    let (chain_values, _) = values.split_at_mut(chain_total);
    secret_preimages(hashes, secret_seed, keys, chain_values);
    let full_walks = [WOTS_TW_CHAIN_LAST_INDEX; MAX_WALKED_CHAINS];
    let (step_counts, _) = full_walks.split_at(chain_total);
    walk_keys(
        hashes,
        keys,
        &[0; MAX_WALKED_CHAINS],
        step_counts,
        chain_values,
    );
    let mut addresses = [Address::EMPTY; MAX_LANES];
    for (address, key) in addresses.iter_mut().zip(keys) {
        *address = key.public_key_address();
    }
    let (tips, _) = chain_values.as_flattened().as_chunks::<HASH_SIZE_BYTES>();
    let mut tips_per_key: [&[u8]; MAX_LANES] = [&[]; MAX_LANES];
    for (key_tips, chain_tips) in tips_per_key.iter_mut().zip(tips.chunks(chains_per_key)) {
        *key_tips = chain_tips.as_flattened();
    }
    let lane_count = keys.len().min(MAX_LANES);
    let (used_addresses, _) = addresses.split_at(lane_count);
    let (used_tips, _) = tips_per_key.split_at(lane_count);
    hashes.t_many(used_addresses, used_tips, public_keys);
}

/// The chain values of one key at `indexes`: the WOTS signature's values.
pub(crate) fn wots_sign_chains(
    hashes: &mut TweakableHash,
    secret_seed: &HashValue,
    key: WotsKey,
    indexes: &[u8],
    signature_values: &mut [HashValue],
) {
    #[cfg(any(feature = "arm-sha2", feature = "x86-sha-ni"))]
    if hashes.whole_signature_values(secret_seed, key, indexes, signature_values) {
        return;
    }
    secret_preimages(
        hashes,
        secret_seed,
        std::slice::from_ref(&key),
        signature_values,
    );
    walk_keys(
        hashes,
        std::slice::from_ref(&key),
        &[0; MAX_WALKED_CHAINS],
        indexes,
        signature_values,
    );
}

/// `PRF(pk_seed, sk_seed, ADRS)` for every chain of every key: the secret preimages.
fn secret_preimages(
    hashes: &mut TweakableHash,
    secret_seed: &HashValue,
    keys: &[WotsKey],
    preimages: &mut [HashValue],
) {
    let mut blocks = [[0; SHA256_BLOCK_SIZE_BYTES]; MAX_WALKED_CHAINS];
    let mut slots = blocks.iter_mut();
    for key in keys {
        let prf_address = key.prf_address();
        for (chain_index, block) in (0_u32..).zip(slots.by_ref().take(key.chain_count())) {
            *block = f_block(&prf_address.with_chain_index(chain_index), secret_seed);
        }
    }
    let (used_blocks, _) = blocks.split_at_mut(preimages.len().min(MAX_WALKED_CHAINS));
    hashes.hash_blocks(used_blocks, preimages);
    wipe_blocks(&mut blocks);
}

/// Walks the chains of `keys` from index 0 for `step_counts` steps, secrets wiped.
fn walk_keys(
    hashes: &mut TweakableHash,
    keys: &[WotsKey],
    zero_start_indexes: &[u8; MAX_WALKED_CHAINS],
    step_counts: &[u8],
    values: &mut [HashValue],
) {
    let Some(first_key) = keys.first() else {
        return;
    };
    let mut key_addresses = [Address::EMPTY; MAX_LANES];
    for (address, key) in key_addresses.iter_mut().zip(keys) {
        *address = key.hash_address();
    }
    let (start_indexes, _) = zero_start_indexes.split_at(values.len().min(MAX_WALKED_CHAINS));
    let walk = ChainWalk {
        key_addresses: &key_addresses,
        chains_per_key: first_key.chain_count(),
        start_indexes,
        step_counts,
        secrecy: Secrecy::Secret,
    };
    if keys.len() == 1 {
        walk_chains::<ONE_KEY_CHAINS>(hashes, &walk, values);
    } else {
        walk_chains::<MAX_WALKED_CHAINS>(hashes, &walk, values);
    }
}

// One block per chain fits the walk's capacity for one key per lane.
const _: () = assert!(MAX_WALKED_CHAINS >= MAX_LANES * WOTS_TW_CHAIN_COUNT);
