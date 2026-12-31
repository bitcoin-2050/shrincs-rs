// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The 22-byte addresses (`ADRS`) that tweak every hash of BIP 363 ("ADRS").
//!
//! Layout: a height byte and an 8-byte big-endian index (the hypertree `layer` and
//! `tree_address` on the stateless path, an FXMSS node's height and index on the
//! stateful path), the type byte, then three 32-bit big-endian payload words whose
//! meaning depends on the type ("ADRS Payloads"). Unused words are zero.

use crate::params::ADDRESS_SIZE_BYTES;

/// The `ADRS` type byte ("ADRS Types").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum AddressType {
    /// `SL_WOTS_TW_HASH`: a step of a WOTS-TW chain.
    WotsTwHash = 0,
    /// `SL_WOTS_TW_PK`: the compression of a WOTS-TW public key.
    WotsTwPublicKey = 1,
    /// `SL_XMSS_TREE`: a node of a hypertree XMSS tree.
    XmssTree = 2,
    /// `SL_FORS_TREE`: a node or leaf of a FORS tree.
    ForsTree = 3,
    /// `SL_FORS_ROOTS`: the compression of the FORS roots.
    ForsRoots = 4,
    /// `SL_WOTS_TW_PRF`: a WOTS-TW secret preimage.
    WotsTwPrf = 5,
    /// `SL_FORS_PRF`: a FORS secret preimage.
    ForsPrf = 6,
    /// `SF_WOTS_C_HASH`: a step of a WOTS+C chain.
    WotsCHash = 16,
    /// `SF_WOTS_C_PK`: the compression of a WOTS+C public key.
    WotsCPublicKey = 17,
    /// `SF_FXMSS_TREE`: a node of the FXMSS tree.
    FxmssTree = 18,
    /// `SF_WOTS_C_PRF`: a WOTS+C secret preimage.
    WotsCPrf = 21,
    /// `SF_WOTS_C_GRIND`: a WOTS+C grinding attempt.
    WotsCGrind = 22,
}

/// The common prefix: on the stateless path a hypertree layer and the index of an XMSS
/// tree in it; on the stateful path an FXMSS node's height and index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AddressPrefix {
    /// `layer` or `node_height`.
    pub(crate) height: u8,
    /// `tree_address` or `node_index`.
    pub(crate) index: u64,
}

/// Offset of the index of the prefix, after the height byte.
const INDEX_OFFSET: usize = 1;
/// Offset of the type byte.
const TYPE_OFFSET: usize = 9;
/// Offset of the first payload word.
const FIRST_WORD_OFFSET: usize = 10;
/// Offset of the second payload word: the chain index of the chain types.
pub(crate) const CHAIN_INDEX_OFFSET: usize = 14;
/// Offset of the third payload word: the hash index of the chain types.
pub(crate) const HASH_INDEX_OFFSET: usize = 18;
/// Bytes of a payload word.
const WORD_SIZE_BYTES: usize = 4;
const _: () = assert!(HASH_INDEX_OFFSET + WORD_SIZE_BYTES == ADDRESS_SIZE_BYTES);
const _: () = assert!(CHAIN_INDEX_OFFSET + WORD_SIZE_BYTES == HASH_INDEX_OFFSET);
const _: () = assert!(FIRST_WORD_OFFSET + WORD_SIZE_BYTES == CHAIN_INDEX_OFFSET);
const _: () = assert!(INDEX_OFFSET + 8 == TYPE_OFFSET);

/// A serialized address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Address {
    bytes: [u8; ADDRESS_SIZE_BYTES],
}

/// The three payload words of an address, unused ones zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Payload {
    first: u32,
    second: u32,
    third: u32,
}

impl Payload {
    /// The payload of an address that has none.
    const UNUSED: Payload = Payload {
        first: 0,
        second: 0,
        third: 0,
    };
}

impl Address {
    /// An all-zero address: a placeholder, never hashed.
    pub(crate) const EMPTY: Address = Address {
        bytes: [0; ADDRESS_SIZE_BYTES],
    };

    /// The serialized address.
    pub(crate) fn as_bytes(&self) -> &[u8; ADDRESS_SIZE_BYTES] {
        &self.bytes
    }

    /// `Address.pack` of the BIP: prefix, type, three payload words.
    fn pack(address_prefix: AddressPrefix, address_type: AddressType, payload: Payload) -> Address {
        let mut bytes = [0; ADDRESS_SIZE_BYTES];
        bytes[0] = address_prefix.height;
        bytes[INDEX_OFFSET..TYPE_OFFSET].copy_from_slice(&address_prefix.index.to_be_bytes());
        bytes[TYPE_OFFSET] = address_type as u8;
        bytes[FIRST_WORD_OFFSET..CHAIN_INDEX_OFFSET].copy_from_slice(&payload.first.to_be_bytes());
        bytes[CHAIN_INDEX_OFFSET..HASH_INDEX_OFFSET].copy_from_slice(&payload.second.to_be_bytes());
        bytes[HASH_INDEX_OFFSET..ADDRESS_SIZE_BYTES].copy_from_slice(&payload.third.to_be_bytes());
        Address { bytes }
    }

    /// `WotsTwHash`: the step `hash_index` of chain `chain_index` of a WOTS-TW key.
    pub(crate) fn wots_tw_hash(
        address_prefix: AddressPrefix,
        keypair_index: u32,
        chain_index: u32,
    ) -> Self {
        let payload = Payload {
            first: keypair_index,
            second: chain_index,
            third: 0,
        };
        Address::pack(address_prefix, AddressType::WotsTwHash, payload)
    }

    /// `WotsTwPk`: the compression of a WOTS-TW public key.
    pub(crate) fn wots_tw_public_key(address_prefix: AddressPrefix, keypair_index: u32) -> Address {
        let payload = Payload {
            first: keypair_index,
            ..Payload::UNUSED
        };
        Address::pack(address_prefix, AddressType::WotsTwPublicKey, payload)
    }

    /// `WotsTwPrf`: the secret preimage of a WOTS-TW chain.
    pub(crate) fn wots_tw_prf(
        address_prefix: AddressPrefix,
        keypair_index: u32,
        chain_index: u32,
    ) -> Self {
        let payload = Payload {
            first: keypair_index,
            second: chain_index,
            third: 0,
        };
        Address::pack(address_prefix, AddressType::WotsTwPrf, payload)
    }

    /// `XmssTree`: the node at `tree_height` and `tree_index` of an XMSS tree.
    pub(crate) fn xmss_tree(
        address_prefix: AddressPrefix,
        tree_height: u32,
        tree_index: u32,
    ) -> Self {
        let payload = Payload {
            first: 0,
            second: tree_height,
            third: tree_index,
        };
        Address::pack(address_prefix, AddressType::XmssTree, payload)
    }

    /// `ForsTree`: the node at `tree_height` and forest-wide `tree_index` of a FORS key.
    pub(crate) fn fors_tree(
        address_prefix: AddressPrefix,
        keypair_index: u32,
        node: ForsNode,
    ) -> Self {
        let payload = Payload {
            first: keypair_index,
            second: node.height,
            third: node.index,
        };
        Address::pack(address_prefix, AddressType::ForsTree, payload)
    }

    /// `ForsRoots`: the compression of a FORS key's roots.
    pub(crate) fn fors_roots(address_prefix: AddressPrefix, keypair_index: u32) -> Address {
        let payload = Payload {
            first: keypair_index,
            ..Payload::UNUSED
        };
        Address::pack(address_prefix, AddressType::ForsRoots, payload)
    }

    /// `ForsPrf`: the secret preimage of a FORS leaf, by forest-wide index.
    pub(crate) fn fors_prf(
        address_prefix: AddressPrefix,
        keypair_index: u32,
        leaf_index: u32,
    ) -> Self {
        let payload = Payload {
            first: keypair_index,
            second: 0,
            third: leaf_index,
        };
        Address::pack(address_prefix, AddressType::ForsPrf, payload)
    }

    /// `WotsCHash`: a step of chain `chain_index` of the WOTS+C key at `address_prefix`.
    pub(crate) fn wots_c_hash(address_prefix: AddressPrefix, chain_index: u32) -> Address {
        let payload = Payload {
            first: 0,
            second: chain_index,
            third: 0,
        };
        Address::pack(address_prefix, AddressType::WotsCHash, payload)
    }

    /// `WotsCPk`: the compression of the WOTS+C public key at `address_prefix`.
    pub(crate) fn wots_c_public_key(address_prefix: AddressPrefix) -> Address {
        Address::pack(address_prefix, AddressType::WotsCPublicKey, Payload::UNUSED)
    }

    /// `WotsCPrf`: the secret preimage of a WOTS+C chain, bound to the tree structure.
    pub(crate) fn wots_c_prf(
        address_prefix: AddressPrefix,
        structure: [u8; 2],
        chain_index: u32,
    ) -> Self {
        let [tree_shape, tree_depth] = structure;
        let payload = Payload {
            first: (u32::from(tree_shape) << 24) | (u32::from(tree_depth) << 16),
            second: chain_index,
            third: 0,
        };
        Address::pack(address_prefix, AddressType::WotsCPrf, payload)
    }

    /// `WotsCGrind`: the grinding of the WOTS+C key at `address_prefix`.
    pub(crate) fn wots_c_grind(address_prefix: AddressPrefix) -> Address {
        Address::pack(address_prefix, AddressType::WotsCGrind, Payload::UNUSED)
    }

    /// `FxmssTree`: the FXMSS node at `address_prefix`.
    pub(crate) fn fxmss_tree(address_prefix: AddressPrefix) -> Address {
        Address::pack(address_prefix, AddressType::FxmssTree, Payload::UNUSED)
    }

    /// The same address with another chain index (second payload word).
    pub(crate) fn with_chain_index(mut self, chain_index: u32) -> Address {
        self.bytes[CHAIN_INDEX_OFFSET..HASH_INDEX_OFFSET]
            .copy_from_slice(&chain_index.to_be_bytes());
        self
    }
}

/// A node of a FORS key: its height, and its index counted across the whole forest
/// ("On Merkle Tree Positions").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ForsNode {
    pub(crate) height: u32,
    pub(crate) index: u32,
}

#[cfg(test)]
impl Address {
    /// An address from raw bytes, for the tests that build one step by hand.
    pub(crate) fn from_bytes_for_tests(bytes: [u8; ADDRESS_SIZE_BYTES]) -> Address {
        Address { bytes }
    }
}
