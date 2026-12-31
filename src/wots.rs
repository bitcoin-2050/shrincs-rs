// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The verifier's side of the two Winternitz one-time signatures: WOTS-TW on the
//! stateless path (FIPS 205, Algorithm 8) and WOTS+C on the stateful path (BIP 363,
//! "WOTS+C").

use crate::address::{Address, AddressPrefix};
use crate::chains::{ChainWalk, ONE_KEY_CHAINS, Secrecy, walk_public_chains};
use crate::engine::HashValue;
use crate::hash_values::{hash_values, joined_values};
use crate::indexes::{wots_c_constant_sum_indexes, wots_tw_message_to_indexes};
use crate::params::{
    SHA256_DIGEST_SIZE_BYTES, WOTS_C_CHAIN_COUNT, WOTS_C_CHAIN_LAST_INDEX,
    WOTS_C_CHAINS_SIZE_BYTES, WOTS_TW_CHAIN_COUNT, WOTS_TW_CHAIN_LAST_INDEX,
    WOTS_TW_CHAINS_SIZE_BYTES,
};
use crate::tweakable::TweakableHash;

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
    #[cfg(any(feature = "arm-sha2", feature = "x86-sha-ni"))]
    if let Some(public_key) = hashes.whole_key_from_signature(
        [
            &Address::wots_tw_hash(key_pair.tree, key_pair.keypair_index, 0),
            &Address::wots_tw_public_key(key_pair.tree, key_pair.keypair_index),
        ],
        &start_indexes,
        chain_values,
    ) {
        return public_key;
    }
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
    walk_public_chains::<ONE_KEY_CHAINS>(hashes, walk, &mut chain_tips);
    let public_key_address = Address::wots_tw_public_key(key_pair.tree, key_pair.keypair_index);
    let tips: [u8; WOTS_TW_CHAINS_SIZE_BYTES] = joined_values(&chain_tips);
    hashes.compress_values(&public_key_address, &tips)
}

/// The WOTS+C signature of an FXMSS leaf, decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WotsCSignature<'signature> {
    /// The grinding counter.
    pub(crate) counter: u16,
    /// The value of each chain, one after the other.
    pub(crate) chain_values: &'signature [u8; WOTS_C_CHAINS_SIZE_BYTES],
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
    #[cfg(any(feature = "arm-sha2", feature = "x86-sha-ni"))]
    if let Some(public_key) = hashes.whole_key_from_signature(
        [
            &Address::wots_c_hash(leaf, 0),
            &Address::wots_c_public_key(leaf),
        ],
        &start_indexes,
        signature.chain_values.as_chunks().0,
    ) {
        return Ok(public_key);
    }
    let step_counts = remaining_steps(&start_indexes, WOTS_C_CHAIN_LAST_INDEX);
    let walk = ChainWalk {
        key_addresses: &[Address::wots_c_hash(leaf, 0)],
        chains_per_key: WOTS_C_CHAIN_COUNT,
        start_indexes: &start_indexes,
        step_counts: &step_counts,
        secrecy: Secrecy::Public,
    };
    let mut chain_tips: [HashValue; WOTS_C_CHAIN_COUNT] = hash_values(signature.chain_values);
    walk_public_chains::<ONE_KEY_CHAINS>(hashes, walk, &mut chain_tips);
    let public_key_address = Address::wots_c_public_key(leaf);
    let tips: [u8; WOTS_C_CHAINS_SIZE_BYTES] = joined_values(&chain_tips);
    Ok(hashes.compress_values(&public_key_address, &tips))
}

/// The steps from each start index to the last index of its chain.
#[expect(
    clippy::indexing_slicing,
    reason = "both arrays have `CHAINS` elements"
)]
fn remaining_steps<const CHAINS: usize>(
    start_indexes: &[u8; CHAINS],
    last_index: u8,
) -> [u8; CHAINS] {
    let mut step_counts = [0; CHAINS];
    let mut chain = 0;
    while chain < CHAINS {
        // Start indexes come from 4-bit values: never above the last index.
        step_counts[chain] = last_index.saturating_sub(start_indexes[chain]);
        chain += 1;
    }
    step_counts
}

#[cfg(test)]
mod tests {
    use super::{WOTS_C_CHAIN_LAST_INDEX, remaining_steps};

    /// A start index past the end of its chain leaves no step to make.
    #[test]
    fn breaking_a_start_index_above_the_last_one_leaves_no_step() {
        assert_eq!(
            remaining_steps(&[0, 15, 16, 255], WOTS_C_CHAIN_LAST_INDEX),
            [15, 0, 0, 0]
        );
    }
}
