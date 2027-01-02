// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Work that an engine on the instructions of the processor may take whole, instead of one block after another: it
//! then keeps in registers what goes from one hash to the next. The engine answers whether it did the work. When it
//! did not, the generic code does, with the same result and as many compressions.

use crate::engine::{Block, HashValue};
#[cfg(any(
    all(
        feature = "arm-sha2",
        target_arch = "aarch64",
        target_endian = "little"
    ),
    all(feature = "x86-avx2", target_arch = "x86_64")
))]
use crate::whole_constructions::Construction;

/// Independent blocks, and the first 16 bytes of the state that each gives.
pub(crate) struct Blocks<'work> {
    pub(crate) blocks: &'work [Block],
    pub(crate) outputs: &'work mut [HashValue],
}

/// What an engine may do whole. Every one does the first.
pub(crate) enum Work<'work> {
    Blocks(Blocks<'work>),
    #[cfg(any(
        all(
            feature = "arm-sha2",
            target_arch = "aarch64",
            target_endian = "little"
        ),
        all(feature = "x86-avx2", target_arch = "x86_64")
    ))]
    Construction(Construction<'work>),
}

/// On a target whose engine takes blocks alone, no construction is done whole: the callers go on with the generic code.
#[cfg(not(any(
    all(
        feature = "arm-sha2",
        target_arch = "aarch64",
        target_endian = "little"
    ),
    all(feature = "x86-avx2", target_arch = "x86_64")
)))]
mod absent {
    use crate::address::Address;
    use crate::engine::{Block, HashValue};
    use crate::params::SPHX_FORS_COUNT;
    use crate::trees::ForsSignature;
    use crate::tweakable::TweakableHash;
    use crate::wots::WotsTwKeyPair;
    use crate::wots_keys::WotsKey;

    #[expect(
        clippy::unused_self,
        reason = "the functions of `whole_constructions.rs`, for the same callers"
    )]
    impl TweakableHash {
        pub(crate) fn whole_public_keys(
            &mut self,
            _secret_seed: &HashValue,
            _keys: &[WotsKey],
            _outputs: &mut [HashValue],
        ) -> bool {
            false
        }

        pub(crate) fn whole_signature_values(
            &mut self,
            _secret_seed: &HashValue,
            _key: WotsKey,
            _indexes: &[u8],
            _values: &mut [HashValue],
        ) -> bool {
            false
        }

        pub(crate) fn whole_grind(
            &mut self,
            _block_of_counter_zero: &Block,
            _digit_sum: u32,
            _found: &mut Option<(u16, HashValue)>,
        ) -> bool {
            false
        }

        pub(crate) fn whole_leaves_of_fors(
            &mut self,
            _secret_seed: &HashValue,
            _secrets_and_nodes: [&Address; 2],
            _first_index: u32,
            _leaves: &mut [HashValue],
        ) -> bool {
            false
        }

        pub(crate) fn whole_parents(
            &mut self,
            _nodes_address: &Address,
            _height_and_first_index: [u32; 2],
            _children: &[HashValue],
            _outputs: &mut [HashValue],
        ) -> bool {
            false
        }

        pub(crate) fn whole_key_from_signature(
            &mut self,
            _chains_and_public_key: [&Address; 2],
            _indexes: &[u8],
            _values: &[HashValue],
        ) -> Option<HashValue> {
            None
        }

        pub(crate) fn whole_fors_key_from_signature(
            &mut self,
            _signature: &ForsSignature<'_>,
            _leaf_indexes: &[u32; SPHX_FORS_COUNT],
            _key_pair: WotsTwKeyPair,
        ) -> Option<HashValue> {
            None
        }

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
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{ProptestConfig, any, prop, proptest};

    use super::{Blocks, Work};
    use crate::address::{Address, AddressPrefix};
    use crate::engine::{HashEngine, HashValue, Sha256Engine};
    use crate::fxmss_sign::grind_counter;
    use crate::params::{FORS_DIGEST_SIZE_BYTES, FORS_SIGNATURE_SIZE_BYTES, SPHX_XMSS_HEIGHT};
    use crate::treehash::{ForsLeaves, LeafSource, Tree, WotsTwLeaves, root_and_path};
    use crate::trees::{ForsSignature, fors_public_key_from_signature, xmss_root_from_leaf};
    use crate::tweakable::TweakableHash;
    use crate::wots::{
        WotsCSignature, WotsTwKeyPair, wots_c_public_key_from_signature,
        wots_tw_public_key_from_signature,
    };
    use crate::wots_keys::{WotsKey, wots_public_keys, wots_sign_chains};

    const SECRET_SEED: HashValue = [0x5c; 16];
    /// Where the counter of `H_grind` stands in its block: the low half of the word 12.
    const COUNTER_PLACE: usize = 50;

    /// What `compute` gives on an engine, and the compressions that it takes.
    fn result_on<Output>(
        engine: Sha256Engine,
        public_seed: &HashValue,
        compute: impl Fn(&mut TweakableHash) -> Output,
    ) -> (Output, u64) {
        let mut hashes = TweakableHash::new(HashEngine::new(engine), public_seed);
        let output = compute(&mut hashes);
        (output, hashes.compressions())
    }

    /// The fastest engine does the work whole; the portable one takes the generic code. Same result, same count.
    fn check_both<Output: PartialEq + std::fmt::Debug>(
        public_seed: &HashValue,
        compute: impl Fn(&mut TweakableHash) -> Output,
    ) {
        let whole = result_on(Sha256Engine::fastest(), public_seed, &compute);
        let generic = result_on(Sha256Engine::portable(), public_seed, &compute);
        assert_eq!(whole, generic);
    }

    fn hypertree_key(tree: AddressPrefix, keypair_index: u32) -> WotsKey {
        WotsKey::HypertreeLeaf {
            tree,
            keypair_index,
        }
    }

    /// The portable engine leaves every work to the generic code, and does not touch the outputs.
    #[test]
    fn breaking_the_portable_engine_does_no_work_whole() {
        let mut hashes = TweakableHash::new(HashEngine::new(Sha256Engine::portable()), &[1; 16]);
        let before = hashes.compressions();
        let mut outputs = [[9; 16]; 2];
        let work = Work::Blocks(Blocks {
            blocks: &[[0; 64]; 2],
            outputs: &mut outputs,
        });
        assert!(!hashes.does_whole(work));
        assert_eq!(outputs, [[9; 16]; 2]);
        assert_eq!(hashes.compressions(), before);
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(48))]

        /// One to four keys of each scheme, at any place of any tree.
        #[test]
        fn derived_public_keys_are_the_same_whole_or_not(
            public_seed in any::<HashValue>(),
            height in any::<u8>(),
            index in any::<u64>(),
            keypair_index in any::<u32>(),
            structure in any::<[u8; 2]>(),
        ) {
            let tree = AddressPrefix { height, index };
            for key_count in 1..=4 {
                for is_of_the_hypertree in [true, false] {
                    let keys: Vec<WotsKey> = (0..key_count)
                        .map(|number: u8| if is_of_the_hypertree {
                            hypertree_key(tree, keypair_index.wrapping_add(u32::from(number)))
                        } else {
                            let leaf = AddressPrefix { height: height.wrapping_add(number), index };
                            WotsKey::FxmssLeaf { leaf, structure }
                        })
                        .collect();
                    check_both(&public_seed, |hashes| {
                        let mut public_keys = vec![[0; 16]; keys.len()];
                        wots_public_keys(hashes, &SECRET_SEED, &keys, &mut public_keys);
                        public_keys
                    });
                }
            }
        }

        /// A signature of any message, and the public key it leads to: every length of walk, and every number of
        /// chains left over by the groups of four.
        #[test]
        fn inverse_the_values_of_a_signature_lead_to_the_public_key(
            public_seed in any::<HashValue>(),
            message in any::<HashValue>(),
            keypair_index in any::<u32>(),
        ) {
            let tree = AddressPrefix { height: 2, index: 77 };
            let key = hypertree_key(tree, keypair_index);
            let key_pair = WotsTwKeyPair { tree, keypair_index };
            let indexes = crate::indexes::wots_tw_message_to_indexes(&message);
            let sign = |hashes: &mut TweakableHash| {
                let mut values = [[0; 16]; 35];
                wots_sign_chains(hashes, &SECRET_SEED, key, &indexes, &mut values);
                values
            };
            check_both(&public_seed, sign);
            let (values, _) = result_on(Sha256Engine::fastest(), &public_seed, sign);
            let verify = |hashes: &mut TweakableHash| {
                wots_tw_public_key_from_signature(hashes, &values, &message, key_pair)
            };
            check_both(&public_seed, verify);
            let (from_signature, _) = result_on(Sha256Engine::fastest(), &public_seed, verify);
            let (public_key, _) = result_on(Sha256Engine::fastest(), &public_seed, |hashes| {
                let mut public_key = [[0; 16]];
                wots_public_keys(hashes, &SECRET_SEED, &[key], &mut public_key);
                public_key[0]
            });
            assert_eq!(from_signature, public_key);
        }

        /// The counter found is the smallest one, and the 32 chains of a leaf walk as they should from it.
        #[test]
        fn derived_the_counter_found_is_the_same_whole_or_not(
            public_seed in any::<HashValue>(),
            digest in any::<[u8; 32]>(),
            height in any::<u8>(),
            index in any::<u64>(),
            chain_values in prop::collection::vec(any::<u8>(), 512),
        ) {
            let leaf = AddressPrefix { height, index };
            check_both(&public_seed, |hashes| grind_counter(hashes, &digest, leaf));
            let (found, _) = result_on(Sha256Engine::fastest(), &public_seed, |hashes| {
                grind_counter(hashes, &digest, leaf)
            });
            let (counter, _) = found.expect("one counter in 65 is good");
            let signature = WotsCSignature {
                counter,
                chain_values: chain_values.as_slice().try_into().unwrap(),
            };
            check_both(&public_seed, |hashes| {
                wots_c_public_key_from_signature(hashes, &signature, &digest, leaf)
            });
        }

        /// Any path from any leaf.
        #[test]
        fn derived_a_climb_is_the_same_whole_or_not(
            public_seed in any::<HashValue>(),
            leaf in any::<HashValue>(),
            keypair_index in any::<u32>(),
            path in any::<[HashValue; SPHX_XMSS_HEIGHT as usize]>(),
        ) {
            let tree = AddressPrefix { height: 4, index: 0 };
            check_both(&public_seed, |hashes| {
                xmss_root_from_leaf(hashes, leaf, keypair_index, tree, &path)
            });
        }

        /// The forest that any digest chooses, from any values.
        #[test]
        fn derived_a_fors_key_is_the_same_whole_or_not(
            public_seed in any::<HashValue>(),
            digest in any::<[u8; FORS_DIGEST_SIZE_BYTES]>(),
            keypair_index in any::<u32>(),
            bytes in prop::collection::vec(any::<u8>(), FORS_SIGNATURE_SIZE_BYTES),
        ) {
            let tree = AddressPrefix { height: 0, index: 1 << 35 };
            let signature = ForsSignature { bytes: &bytes };
            check_both(&public_seed, |hashes| {
                fors_public_key_from_signature(hashes, &signature, &digest, tree, keypair_index)
            });
        }
    }

    /// Leaves whose indexes begin anywhere, on both sides of 65,536 too, where the word before the index changes.
    #[test]
    fn derived_fors_leaves_are_the_same_whole_or_not() {
        let leaves = ForsLeaves {
            secret_seed: &SECRET_SEED,
            tree: AddressPrefix {
                height: 0,
                index: 3,
            },
            keypair_index: 511,
        };
        for first_index in [0, 1, 65_530, 65_533, 65_535, 65_536, 131_069] {
            for count in [1, 2, 3, 4, 5, 15, 16, 17, 35] {
                check_both(&[7; 16], |hashes| {
                    let mut outputs = vec![[0; 16]; count];
                    leaves.leaves(hashes, first_index, &mut outputs);
                    outputs
                });
            }
        }
    }

    /// Trees of every height up to two chunks, their paths included. The nodes of the last ones have indexes on both
    /// sides of 65,536.
    #[test]
    fn derived_trees_are_the_same_whole_or_not() {
        let fors = ForsLeaves {
            secret_seed: &SECRET_SEED,
            tree: AddressPrefix {
                height: 0,
                index: 9,
            },
            keypair_index: 2,
        };
        for height in 0..=9 {
            for first_tree in [0, (65_536 >> height) - 1, 65_536 >> height] {
                let tree = Tree {
                    source: &fors,
                    height,
                    first_leaf_index: first_tree << height,
                    wanted_leaf: (1 << height) - 1,
                };
                check_both(&[8; 16], |hashes| root_and_path(hashes, tree));
            }
        }
        let keys = WotsTwLeaves {
            secret_seed: &SECRET_SEED,
            tree: AddressPrefix {
                height: 1,
                index: 5,
            },
        };
        let tree = Tree {
            source: &keys,
            height: 4,
            first_leaf_index: 16,
            wanted_leaf: 6,
        };
        check_both(&[8; 16], |hashes| root_and_path(hashes, tree));
    }

    /// The digit sum of a hash goes up to 480: no counter gives 481, and the search ends after the last of them.
    #[test]
    fn breaking_a_digit_sum_that_no_counter_gives_finds_none() {
        let mut hashes = TweakableHash::new(HashEngine::new(Sha256Engine::fastest()), &[1; 16]);
        let before = hashes.compressions();
        let mut found = None;
        if hashes.whole_grind(&[0; 64], 481, &mut found) {
            assert_eq!(found, None);
            assert_eq!(hashes.compressions() - before, 1 << 16);
        }
    }

    /// The counter found is the first whose hash has the sum, whichever of the hashes side by side it is, and the
    /// counters before it are all tried.
    #[test]
    fn derived_the_counter_found_is_the_first_of_all() {
        let digit_sum = |hash: &HashValue| -> u32 {
            hash.iter()
                .map(|byte| u32::from(byte >> 4) + u32::from(byte & 15))
                .sum()
        };
        for first_byte in 0..32 {
            let mut block = [0; 64];
            block[0] = first_byte;
            let mut found = None;
            let mut hashes = TweakableHash::new(HashEngine::new(Sha256Engine::fastest()), &[1; 16]);
            let before = hashes.compressions();
            if !hashes.whole_grind(&block, 240, &mut found) {
                return;
            }
            let compressions = hashes.compressions() - before;
            let (counter, hash) = found.unwrap();
            let mut portable =
                TweakableHash::new(HashEngine::new(Sha256Engine::portable()), &[1; 16]);
            for tried in 0..=counter {
                let mut output = [[0; 16]];
                block[COUNTER_PLACE..COUNTER_PLACE + 2].copy_from_slice(&tried.to_be_bytes());
                portable.hash_blocks(&[block], &mut output);
                assert_eq!(digit_sum(&output[0]) == 240, tried == counter);
                assert!(tried != counter || output[0] == hash);
            }
            assert!(compressions > u64::from(counter) && compressions <= u64::from(counter) + 8);
        }
    }

    /// Walks that all have one length, from none to the longest: from the secrets to the indexes, then to the ends.
    #[test]
    fn inverse_walks_of_every_length_lead_to_the_public_key() {
        let tree = AddressPrefix {
            height: 2,
            index: 7,
        };
        let key = hypertree_key(tree, 3);
        let (public_key, _) = result_on(Sha256Engine::portable(), &[6; 16], |hashes| {
            let mut public_keys = [[0; 16]];
            wots_public_keys(hashes, &SECRET_SEED, &[key], &mut public_keys);
            public_keys[0]
        });
        for index in 0..16 {
            let mut hashes = TweakableHash::new(HashEngine::new(Sha256Engine::fastest()), &[6; 16]);
            let indexes = [index; 35];
            let mut values = [[0; 16]; 35];
            if !hashes.whole_signature_values(&SECRET_SEED, key, &indexes, &mut values) {
                return;
            }
            let addresses = [&key.hash_address(), &key.public_key_address()];
            let from_signature = hashes.whole_key_from_signature(addresses, &indexes, &values);
            assert_eq!(from_signature, Some(public_key), "chains from {index}");
        }
    }

    /// Values that are already the ends of their chains take no step: the public key is their hash, for any number
    /// of them, those left over by the groups of blocks too.
    #[test]
    fn neutral_values_at_the_end_of_their_chains_do_not_walk() {
        let tree = AddressPrefix {
            height: 2,
            index: 7,
        };
        let key = hypertree_key(tree, 3);
        let addresses = [&key.hash_address(), &key.public_key_address()];
        let ends: Vec<HashValue> = (0..35).map(|number| [number; 16]).collect();
        for chain_count in 1..=35 {
            let values = &ends[..chain_count];
            let (expected, expected_count) =
                result_on(Sha256Engine::portable(), &[6; 16], |hashes| {
                    hashes.compress_values(addresses[1], values.as_flattened())
                });
            let (whole, count) = result_on(Sha256Engine::fastest(), &[6; 16], |hashes| {
                hashes.whole_key_from_signature(addresses, &[15; 35][..chain_count], values)
            });
            if let Some(public_key) = whole {
                assert_eq!((public_key, count), (expected, expected_count));
            }
        }
    }

    /// One block of each size of batch, the published hash of `abc`: what the hashes side by side give is SHA-256.
    #[test]
    fn passing_the_digest_of_abc_comes_from_every_lane() {
        let initial_state = [
            0x6a09_e667,
            0xbb67_ae85,
            0x3c6e_f372,
            0xa54f_f53a,
            0x510e_527f,
            0x9b05_688c,
            0x1f83_d9ab,
            0x5be0_cd19,
        ];
        let mut block = [0; 64];
        block[..4].copy_from_slice(b"abc\x80");
        block[63] = 24;
        let digest_start = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23,
        ];
        for count in 1..=17 {
            let mut outputs = vec![[0; 16]; count];
            HashEngine::new(Sha256Engine::fastest()).hash_from_state(
                &initial_state,
                &vec![block; count],
                &mut outputs,
            );
            assert_eq!(outputs, vec![digest_start; count]);
        }
    }

    /// The addresses of a whole climb are those of the generic one: a node that is not a leaf changes the root.
    #[test]
    fn neutral_the_height_of_the_address_given_does_not_count_twice() {
        let tree = AddressPrefix {
            height: 3,
            index: 1,
        };
        let path = [[2; 16]; SPHX_XMSS_HEIGHT as usize];
        let climb_from = |address: &Address| {
            let mut hashes = TweakableHash::new(HashEngine::new(Sha256Engine::fastest()), &[1; 16]);
            hashes.whole_climb(address, 300, &[3; 16], &path)
        };
        let (expected, _) = result_on(Sha256Engine::portable(), &[1; 16], |hashes| {
            xmss_root_from_leaf(hashes, [3; 16], 300, tree, &path)
        });
        if let Some(root) = climb_from(&Address::xmss_tree(tree, 0, 0)) {
            assert_eq!(root, expected);
        }
    }
}
