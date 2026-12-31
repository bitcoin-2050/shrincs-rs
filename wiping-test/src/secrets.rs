// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The values that must not be left behind, computed here from the seed, from BIP 363 and RFC 2104,
//! without the library's code.

use bitcoin2050_shrincs::FxmssStructure;
use bitcoin2050_shrincs::params::{
    SPHX_LAYER_COUNT, SPHX_XMSS_HEIGHT, WOTS_C_CHAIN_COUNT, WOTS_TW_CHAIN_COUNT,
};
use sha2::digest::generic_array::GenericArray;
use sha2::{Digest as _, Sha256};

/// Bytes of a SHRINCS hash value (`n`).
pub(crate) const HASH_BYTES: usize = 16;
/// `SF_WOTS_C_PRF`, the address type of a WOTS+C secret preimage (BIP 363, "Addresses").
const WOTS_C_PRF_ADDRESS_TYPE: u8 = 21;
/// `WOTS_PRF`, the address type of a WOTS-TW secret preimage (FIPS 205, section 4.2).
const WOTS_TW_PRF_ADDRESS_TYPE: u8 = 5;
/// Bytes of a SHA-256 block.
const BLOCK_BYTES: usize = 64;
/// RFC 2104, section 2: the inner and outer pad bytes.
const HMAC_INNER_PAD_BYTE: u8 = 0x36;
const HMAC_OUTER_PAD_BYTE: u8 = 0x5c;
/// The bytes that pad `sk_prf` to a block: zeros in `PRF_msg_sl`, `0xFF` in `PRF_msg_sf`.
const PRF_KEY_PADDING_BYTES: [u8; 2] = [0x00, 0xff];
/// FIPS 180-4, section 5.3.3: the initial SHA-256 state.
const SHA256_INITIAL_STATE: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// A value that must not be left behind.
#[derive(Clone)]
pub(crate) struct Secret {
    pub(crate) name: &'static str,
    pub(crate) bytes: [u8; HASH_BYTES],
}

/// Every secret of the key made from `seed` with `structure`.
pub(crate) fn secrets_of(seed: &[u8; 48], structure: FxmssStructure) -> Vec<Secret> {
    let (secret_seed, rest) = seed.split_at(HASH_BYTES);
    let (message_seed, public_seed) = rest.split_at(HASH_BYTES);
    let secret_seed = to_hash_value(secret_seed);
    let message_seed = to_hash_value(message_seed);
    let public_seed = to_hash_value(public_seed);
    let mut secrets = vec![
        secret("sk_seed", secret_seed),
        secret("sk_prf", message_seed),
        secret(
            "HMAC inner key",
            xor_bytes(message_seed, HMAC_INNER_PAD_BYTE),
        ),
        secret(
            "HMAC outer key",
            xor_bytes(message_seed, HMAC_OUTER_PAD_BYTE),
        ),
    ];
    secrets.extend(hmac_states(&message_seed));
    secrets.extend(fxmss_chain_starts(&secret_seed, &public_seed, structure));
    secrets.extend(top_tree_chain_starts(&secret_seed, &public_seed));
    secrets
}

fn secret(name: &'static str, bytes: [u8; HASH_BYTES]) -> Secret {
    Secret { name, bytes }
}

fn to_hash_value(bytes: &[u8]) -> [u8; HASH_BYTES] {
    let mut value = [0; HASH_BYTES];
    value.copy_from_slice(bytes);
    value
}

fn xor_bytes(value: [u8; HASH_BYTES], pad_byte: u8) -> [u8; HASH_BYTES] {
    value.map(|byte| byte ^ pad_byte)
}

/// The SHA-256 state after the first block of each HMAC: whoever holds it computes the HMAC without
/// the key. Its 32 bytes, as two values, for both paddings of the key and both pads.
fn hmac_states(message_seed: &[u8; HASH_BYTES]) -> Vec<Secret> {
    let mut states = Vec::new();
    for padding_byte in PRF_KEY_PADDING_BYTES {
        let mut key = [padding_byte; BLOCK_BYTES];
        key[..HASH_BYTES].copy_from_slice(message_seed);
        for (pad_byte, name) in [
            (HMAC_INNER_PAD_BYTE, "HMAC inner state"),
            (HMAC_OUTER_PAD_BYTE, "HMAC outer state"),
        ] {
            let state_bytes = state_after_one_block(&key.map(|byte| byte ^ pad_byte));
            let (first_half, second_half) = state_bytes.split_at(HASH_BYTES);
            states.push(secret(name, to_hash_value(first_half)));
            states.push(secret(name, to_hash_value(second_half)));
        }
    }
    states
}

/// The SHA-256 state after compressing `block`, as its words big-endian.
fn state_after_one_block(block: &[u8; BLOCK_BYTES]) -> [u8; 32] {
    let mut state = SHA256_INITIAL_STATE;
    sha2::compress256(&mut state, &[*GenericArray::from_slice(block)]);
    let mut bytes = [0; 32];
    let (slots, _) = bytes.as_chunks_mut::<4>();
    for (slot, word) in slots.iter_mut().zip(state) {
        *slot = word.to_be_bytes();
    }
    bytes
}

/// The starts of the WOTS+C chains of every leaf of the FXMSS tree: making the key computes them
/// all, and signing computes those of the leaves its authentication path needs.
fn fxmss_chain_starts(
    secret_seed: &[u8; HASH_BYTES],
    public_seed: &[u8; HASH_BYTES],
    structure: FxmssStructure,
) -> Vec<Secret> {
    let [shape_byte, depth_byte] = structure.to_bytes();
    let structure_word = (u32::from(shape_byte) << 24) | (u32::from(depth_byte) << 16);
    let mut starts = Vec::new();
    for counter in 0..structure.signature_budget() {
        let leaf = structure
            .leaf_for_counter(counter)
            .expect("every counter below the budget has a leaf");
        for chain_index in 0..WOTS_C_CHAIN_COUNT {
            let chain_index = u32::try_from(chain_index).expect("32 chains");
            let address = address_bytes(
                leaf.height(),
                u64::from(leaf.index()),
                WOTS_C_PRF_ADDRESS_TYPE,
                [structure_word, chain_index, 0],
            );
            let start = prf(public_seed, secret_seed, &address);
            starts.push(secret("start of a WOTS+C chain", start));
        }
    }
    starts
}

/// The starts of the WOTS-TW chains of the top XMSS tree of the hypertree (layer 4, tree 0):
/// making the key computes all of them for the stateless root, and every stateless signature
/// computes them again for its top layer.
fn top_tree_chain_starts(
    secret_seed: &[u8; HASH_BYTES],
    public_seed: &[u8; HASH_BYTES],
) -> Vec<Secret> {
    let top_layer = SPHX_LAYER_COUNT - 1;
    let mut starts = Vec::new();
    for keypair_index in 0..(1_u32 << SPHX_XMSS_HEIGHT) {
        for chain_index in 0..WOTS_TW_CHAIN_COUNT {
            let chain_index = u32::try_from(chain_index).expect("35 chains");
            let address = address_bytes(
                top_layer,
                0,
                WOTS_TW_PRF_ADDRESS_TYPE,
                [keypair_index, chain_index, 0],
            );
            let start = prf(public_seed, secret_seed, &address);
            starts.push(secret("start of a WOTS-TW chain", start));
        }
    }
    starts
}

/// The 22-byte address of BIP 363: height, index on 8 bytes, type, three payload words.
fn address_bytes(height: u8, index: u64, address_type: u8, payload: [u32; 3]) -> Vec<u8> {
    let mut address = vec![height];
    address.extend_from_slice(&index.to_be_bytes());
    address.push(address_type);
    for word in payload {
        address.extend_from_slice(&word.to_be_bytes());
    }
    address
}

/// `PRF(pk_seed, sk_seed, ADRS)`: the first 16 bytes of `SHA-256(pk_seed + zeros(48) + ADRS +
/// sk_seed)`.
fn prf(
    public_seed: &[u8; HASH_BYTES],
    secret_seed: &[u8; HASH_BYTES],
    address: &[u8],
) -> [u8; HASH_BYTES] {
    let mut hasher = Sha256::new();
    hasher.update(public_seed);
    hasher.update([0; BLOCK_BYTES - HASH_BYTES]);
    hasher.update(address);
    hasher.update(secret_seed);
    let digest = hasher.finalize();
    to_hash_value(&digest[..HASH_BYTES])
}
