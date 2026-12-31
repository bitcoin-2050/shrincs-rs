// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The verifier's side of the two Winternitz one-time signatures: WOTS-TW on the
//! stateless path (FIPS 205, Algorithm 8) and WOTS+C on the stateful path (BIP 363,
//! "WOTS+C").

use crate::earlier_forms::address::{Address, AddressPrefix};
use crate::earlier_forms::chains::{ChainWalk, ONE_KEY_CHAINS, Secrecy, walk_chains};
use crate::earlier_forms::engine::HashValue;
use crate::earlier_forms::tweakable::TweakableHash;
use crate::indexes::{wots_c_constant_sum_indexes, wots_tw_message_to_indexes};
use crate::params::{
    SHA256_DIGEST_SIZE_BYTES, WOTS_C_CHAIN_COUNT, WOTS_C_CHAIN_LAST_INDEX, WOTS_TW_CHAIN_COUNT,
    WOTS_TW_CHAIN_LAST_INDEX,
};

/// A WOTS-TW key pair of the hypertree: its XMSS tree and its leaf index there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WotsTwKeyPair {
    pub(crate) tree: AddressPrefix,
    pub(crate) keypair_index: u32,
}

/// `wots_tw_pubkey_from_sig`: the WOTS-TW public key a signature on `message` implies.
pub(crate) fn wots_tw_public_key_from_signature(
    hashes: &mut TweakableHash,
    chain_values: &[HashValue; WOTS_TW_CHAIN_COUNT],
    message: &HashValue,
    key_pair: WotsTwKeyPair,
) -> HashValue {
    let start_indexes = wots_tw_message_to_indexes(message);
    let step_counts = remaining_steps(&start_indexes, WOTS_TW_CHAIN_LAST_INDEX);
    let walk = ChainWalk {
        key_addresses: &[Address::wots_tw_hash(
            key_pair.tree,
            key_pair.keypair_index,
            0,
        )],
        chains_per_key: WOTS_TW_CHAIN_COUNT,
        start_indexes: &start_indexes,
        step_counts: &step_counts,
        secrecy: Secrecy::Public,
    };
    let mut chain_tips = *chain_values;
    walk_chains::<ONE_KEY_CHAINS>(hashes, &walk, &mut chain_tips);
    let public_key_address = Address::wots_tw_public_key(key_pair.tree, key_pair.keypair_index);
    hashes.compress_values(&public_key_address, chain_tips.as_flattened())
}

/// The WOTS+C signature of an FXMSS leaf, decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WotsCSignature<'signature> {
    /// The grinding counter.
    pub(crate) counter: u16,
    /// One value per chain.
    pub(crate) chain_values: &'signature [HashValue; WOTS_C_CHAIN_COUNT],
}

/// Why a WOTS+C signature yields no public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CounterRejected {
    pub(crate) counter: u16,
}

/// `wots_c_pubkey_from_sig`: the WOTS+C public key a signature on `message_digest`
/// implies, or the rejection of its counter when the grinding hash does not reach the
/// constant sum.
pub(crate) fn wots_c_public_key_from_signature(
    hashes: &mut TweakableHash,
    signature: &WotsCSignature<'_>,
    message_digest: &[u8; SHA256_DIGEST_SIZE_BYTES],
    leaf: AddressPrefix,
) -> Result<HashValue, CounterRejected> {
    let grind_address = Address::wots_c_grind(leaf);
    let grind_hash = hashes.grind_hash(&grind_address, message_digest, signature.counter);
    let Some(start_indexes) = wots_c_constant_sum_indexes(&grind_hash) else {
        return Err(CounterRejected {
            counter: signature.counter,
        });
    };
    let step_counts = remaining_steps(&start_indexes, WOTS_C_CHAIN_LAST_INDEX);
    let walk = ChainWalk {
        key_addresses: &[Address::wots_c_hash(leaf, 0)],
        chains_per_key: WOTS_C_CHAIN_COUNT,
        start_indexes: &start_indexes,
        step_counts: &step_counts,
        secrecy: Secrecy::Public,
    };
    let mut chain_tips = *signature.chain_values;
    walk_chains::<ONE_KEY_CHAINS>(hashes, &walk, &mut chain_tips);
    let public_key_address = Address::wots_c_public_key(leaf);
    Ok(hashes.compress_values(&public_key_address, chain_tips.as_flattened()))
}

/// The steps from each start index to the last index of its chain.
fn remaining_steps<const CHAINS: usize>(
    start_indexes: &[u8; CHAINS],
    last_index: u8,
) -> [u8; CHAINS] {
    let mut step_counts = [0; CHAINS];
    for (step_count, start_index) in step_counts.iter_mut().zip(start_indexes) {
        // Start indexes come from 4-bit values: never above the last index.
        *step_count = last_index.saturating_sub(*start_index);
    }
    step_counts
}
