// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Eight independent SHA-256 compressions at once on the AVX2 instructions of x86-64 processors.
//!
//! Built only with the feature `x86-avx2`, for x86-64, and taken only on a processor that has no SHA instructions:
//! those are faster (`sha256_x86_lanes.rs`). A value of [`Avx2Lanes`] is the proof that the processor has AVX2, and
//! [`Avx2Lanes::detected`] alone makes one.
//!
//! The only `unsafe` code is one call: Rust asks for `unsafe` to enter a function marked `#[target_feature]` from one
//! that is not. Behind it (`avx2_tweakable.rs`, `avx2_hashes.rs`, `avx2_vectors.rs`) there is safe code alone: no
//! pointer, no access without a check, no assembly.

#![expect(
    unsafe_code,
    reason = "one call into the instructions, once the processor has said that it has them"
)]

use std::arch::is_x86_feature_detected;

use crate::avx2_tweakable;
use crate::engine::{Block, Sha256EngineName};
use crate::sha256_portable::{INITIAL_STATE, Sha256State};
use crate::sha256_portable_lanes;
use crate::whole_work::{Blocks, Work};

/// The AVX2 instructions of a processor that has them: nothing else makes a value of this type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Avx2Lanes {
    was_detected: (),
}

impl Avx2Lanes {
    /// The name of the engine that runs them.
    pub(crate) const NAME: Sha256EngineName = Sha256EngineName::X86Avx2Lanes;

    /// The instructions, if the processor has them and the system keeps their registers.
    pub(crate) fn detected() -> Option<Avx2Lanes> {
        is_x86_feature_detected!("avx2").then_some(Avx2Lanes { was_detected: () })
    }

    /// For every lane `i`, compresses the blocks `block_groups[0][i]`, `block_groups[1][i]`, … into `states[i]`, in
    /// order. The plain code does it: these are messages of several blocks, one or two at a time.
    pub(crate) fn compress_lanes<const LANES: usize>(
        self,
        states: &mut [Sha256State; LANES],
        block_groups: &[[Block; LANES]],
    ) {
        let Avx2Lanes { was_detected: () } = self;
        sha256_portable_lanes::compress_lanes(states, block_groups);
    }

    /// Zeroes the vector registers whole, as every call into the instructions does before it ends: this one has nothing
    /// else to do.
    pub(crate) fn clear_registers(self) {
        let nothing = Work::Blocks(Blocks {
            blocks: &[],
            outputs: &mut [],
        });
        self.run_whole(&INITIAL_STATE, nothing);
    }

    /// Does `work` from the state that has absorbed `pk_seed`. Returns the compressions counted.
    pub(crate) fn run_whole(self, start_state: &Sha256State, work: Work<'_>) -> usize {
        let Avx2Lanes { was_detected: () } = self;
        // SAFETY: the one precondition of the call is that the processor has AVX2, and `self` exists only if it does.
        unsafe { avx2_tweakable::run(start_state, work) }
    }
}

/// The engine asked directly: on a processor that has the SHA instructions as well, the crate never chooses it.
#[cfg(test)]
mod tests {
    use proptest::prelude::{ProptestConfig, any, prop, proptest};

    use super::Avx2Lanes;
    use crate::address::{Address, AddressPrefix, ForsNode};
    use crate::avx2_vectors::LANES;
    use crate::engine::{Block, HashEngine, HashValue, MAX_LANES, Sha256Engine, Sha256EngineName};
    use crate::params::WOTS_C_CONSTANT_SUM;
    use crate::sha256_portable::Sha256State;
    use crate::tweakable::{TweakableHash, f_block, grind_block, h_block};
    use crate::whole_constructions::{
        Construction, Grind, KeyAddresses, KeyFromSignature, LeavesOfFors, Parents, PublicKeys,
        SignatureValues,
    };
    use crate::whole_work::{Blocks, Work};

    const START_STATE: Sha256State = [0x0102_0304, 5, 6, 7, 0xffff_fff8, 9, 10, 11];
    const SECRET_SEED: HashValue = [0x5c; 16];
    const TREE: AddressPrefix = AddressPrefix {
        height: 1,
        index: 77,
    };
    const CHAINS: usize = 35;
    const LAST_INDEX: u8 = 15;

    /// One block, on the plain code.
    fn plain_hash(block: &Block) -> HashValue {
        HashEngine::new(Sha256Engine::portable()).hash_block_from_state(&START_STATE, block)
    }

    fn on_avx2(lanes: Avx2Lanes, construction: Construction<'_>) -> usize {
        lanes.run_whole(&START_STATE, Work::Construction(construction))
    }

    fn blocks_on_avx2(lanes: Avx2Lanes, blocks: &[Block]) -> Vec<HashValue> {
        let mut outputs = vec![[0; 16]; blocks.len()];
        let work = Work::Blocks(Blocks {
            blocks,
            outputs: &mut outputs,
        });
        assert_eq!(lanes.run_whole(&START_STATE, work), blocks.len());
        outputs
    }

    /// Blocks that all differ.
    fn numbered_blocks(count: usize) -> Vec<Block> {
        (0..count)
            .map(|number| {
                std::array::from_fn(|place| u8::try_from((number * 67 + place) % 251).unwrap())
            })
            .collect()
    }

    fn key(keypair_index: u32) -> KeyAddresses {
        KeyAddresses {
            secrets: Address::wots_tw_prf(TREE, keypair_index, 0),
            chains: Address::wots_tw_hash(TREE, keypair_index, 0),
            public_key: Address::wots_tw_public_key(TREE, keypair_index),
        }
    }

    fn public_keys(lanes: Avx2Lanes, keys: &[KeyAddresses]) -> Vec<HashValue> {
        let mut outputs = vec![[0; 16]; keys.len()];
        on_avx2(
            lanes,
            Construction::PublicKeys(PublicKeys {
                secret_seed: &SECRET_SEED,
                keys,
                chain_count: CHAINS,
                outputs: &mut outputs,
            }),
        );
        outputs
    }

    /// The chain values that a signature shows at `indexes`, and the steps counted.
    fn signature_values(lanes: Avx2Lanes, key: &KeyAddresses, indexes: &[u8]) -> Vec<HashValue> {
        let mut values = vec![[0; 16]; indexes.len()];
        let compressions = on_avx2(
            lanes,
            Construction::SignatureValues(SignatureValues {
                secret_seed: &SECRET_SEED,
                key,
                indexes,
                values: &mut values,
            }),
        );
        let steps: usize = indexes.iter().map(|index| usize::from(*index)).sum();
        assert_eq!(compressions, indexes.len() + steps);
        values
    }

    /// Eight at a time, a last group that is not full, one block alone.
    #[test]
    fn passing_any_number_of_blocks_gives_the_hashes_of_the_plain_code() {
        let Some(lanes) = Avx2Lanes::detected() else {
            return;
        };
        for count in 0..=3 * LANES + 1 {
            let blocks = numbered_blocks(count);
            let expected: Vec<HashValue> = blocks.iter().map(plain_hash).collect();
            assert_eq!(blocks_on_avx2(lanes, &blocks), expected, "{count} blocks");
        }
    }

    /// Every bit of a block counts, and no lane sees what is in another.
    #[test]
    fn breaking_a_bit_changed_in_one_lane_changes_the_output_of_that_lane_alone() {
        let Some(lanes) = Avx2Lanes::detected() else {
            return;
        };
        let blocks = numbered_blocks(LANES);
        let before = blocks_on_avx2(lanes, &blocks);
        for bit in 0..8 * 64 {
            let lane = bit % LANES;
            let mut changed = blocks.clone();
            changed[lane][bit / 8] ^= 1 << (bit % 8);
            let after = blocks_on_avx2(lanes, &changed);
            for other in 0..LANES {
                let is_the_same = after[other] == before[other];
                assert_eq!(is_the_same, other != lane, "bit {bit}, lane {other}");
            }
        }
    }

    /// No counter gives digits of an impossible sum: all are tried, and nothing is said to be found.
    #[test]
    fn breaking_a_search_without_a_good_counter_finds_none() {
        let Some(lanes) = Avx2Lanes::detected() else {
            return;
        };
        let highest_sum = 32 * 15;
        let mut found = None;
        let compressions = on_avx2(
            lanes,
            Construction::Grind(Grind {
                block_of_counter_zero: &grind_block(&Address::wots_c_grind(TREE), &[3; 32], 0),
                digit_sum: highest_sum + 1,
                found: &mut found,
            }),
        );
        assert_eq!(found, None);
        assert_eq!(compressions, 1 << 16);
    }

    /// A key has the same public key alone, or beside others whose chains fill the lanes that it leaves.
    #[test]
    fn neutral_a_key_does_not_depend_on_those_beside_it() {
        let Some(lanes) = Avx2Lanes::detected() else {
            return;
        };
        let keys: [KeyAddresses; MAX_LANES] = [key(0), key(1), key(300), key(511)];
        let alone: Vec<HashValue> = keys
            .iter()
            .flat_map(|key| public_keys(lanes, std::slice::from_ref(key)))
            .collect();
        for count in 1..=MAX_LANES {
            assert_eq!(public_keys(lanes, &keys[..count]), alone[..count]);
        }
    }

    /// Blocks that do not all fill a group leave alone what is after their outputs.
    #[test]
    fn neutral_nothing_is_written_after_the_last_output() {
        let Some(lanes) = Avx2Lanes::detected() else {
            return;
        };
        for count in 1..LANES {
            let mut outputs = [[0xee; 16]; LANES];
            let (wanted, _) = outputs.split_at_mut(count);
            let work = Work::Blocks(Blocks {
                blocks: &numbered_blocks(count),
                outputs: wanted,
            });
            lanes.run_whole(&START_STATE, work);
            assert!(outputs[count..].iter().all(|output| *output == [0xee; 16]));
        }
    }

    /// Up to the index of a signature, then on to the end: the public key. Chains that stop at once, at the end, and
    /// all as different as they can be.
    #[test]
    fn inverse_a_signature_leads_back_to_the_public_key_from_every_index() {
        let Some(lanes) = Avx2Lanes::detected() else {
            return;
        };
        let addresses = key(9);
        let expected = public_keys(lanes, std::slice::from_ref(&addresses))[0];
        let same_for_all = (0..=LAST_INDEX).map(|index| vec![index; CHAINS]);
        let one_after_the_other = vec![(0..=LAST_INDEX).cycle().take(CHAINS).collect::<Vec<u8>>()];
        for indexes in same_for_all.chain(one_after_the_other) {
            let values = signature_values(lanes, &addresses, &indexes);
            let mut output = [0; 16];
            on_avx2(
                lanes,
                Construction::KeyFromSignature(KeyFromSignature {
                    chains: &addresses.chains,
                    public_key: &addresses.public_key,
                    indexes: &indexes,
                    values: &values,
                    output: &mut output,
                }),
            );
            assert_eq!(output, expected, "{indexes:?}");
        }
    }

    /// Leaves and nodes whose indexes begin anywhere around 65,536, where a word that eight hashes share changes.
    #[test]
    fn derived_nodes_on_both_sides_of_65536_have_their_own_addresses() {
        let Some(lanes) = Avx2Lanes::detected() else {
            return;
        };
        let node = |height, index| Address::fors_tree(TREE, 4, ForsNode { height, index });
        for first_index in 65_520..=65_537 {
            let mut leaves = [[0; 16]; 2 * LANES + 3];
            let compressions = on_avx2(
                lanes,
                Construction::LeavesOfFors(LeavesOfFors {
                    secret_seed: &SECRET_SEED,
                    secrets: &Address::fors_prf(TREE, 4, 0),
                    nodes: &node(0, 0),
                    first_index,
                    leaves: &mut leaves,
                }),
            );
            assert_eq!(compressions, 2 * leaves.len());
            for (leaf, index) in leaves.iter().zip(first_index..) {
                let secret = plain_hash(&f_block(&Address::fors_prf(TREE, 4, index), &SECRET_SEED));
                assert_eq!(*leaf, plain_hash(&f_block(&node(0, index), &secret)));
            }
            let mut parents = [[0; 16]; LANES + 1];
            let (pairs, _) = leaves.as_chunks::<2>();
            on_avx2(
                lanes,
                Construction::Parents(Parents {
                    nodes_address: &node(0, 0),
                    height: 3,
                    first_index,
                    children: &leaves[..2 * parents.len()],
                    outputs: &mut parents,
                }),
            );
            for ((parent, [left, right]), index) in parents.iter().zip(pairs).zip(first_index..) {
                assert_eq!(*parent, plain_hash(&h_block(&node(3, index), left, right)));
            }
        }
    }

    /// The name that a report gives to the engine.
    #[test]
    fn derived_the_engine_has_a_name_of_its_own() {
        assert_eq!(Avx2Lanes::NAME, Sha256EngineName::X86Avx2Lanes);
        assert_eq!(Avx2Lanes::NAME.to_string(), "x86-avx2-lanes");
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        /// The first good counter, in whichever lane it falls, with the hash that it gives; and the plain code counts
        /// as many compressions.
        #[test]
        fn derived_the_counter_found_is_the_first_good_one(digest in any::<[u8; 32]>()) {
            let Some(lanes) = Avx2Lanes::detected() else {
                return Ok(());
            };
            let address = Address::wots_c_grind(TREE);
            let mut found = None;
            let compressions = on_avx2(lanes, Construction::Grind(Grind {
                block_of_counter_zero: &grind_block(&address, &digest, 0),
                digit_sum: WOTS_C_CONSTANT_SUM,
                found: &mut found,
            }));
            let first_good = (0..=u16::MAX)
                .map(|counter| (counter, plain_hash(&grind_block(&address, &digest, counter))))
                .find(|(_, hash)| {
                    let digits = hash.iter().map(|byte| u32::from(byte >> 4) + u32::from(byte & 15));
                    digits.sum::<u32>() == WOTS_C_CONSTANT_SUM
                });
            assert_eq!(found, first_good);
            let (counter, _) = first_good.unwrap();
            assert_eq!(compressions, (usize::from(counter) / MAX_LANES + 1) * MAX_LANES);
        }

        /// The whole key, against the generic code on the plain engine, from any seed of the key.
        #[test]
        fn derived_public_keys_are_those_of_the_plain_code(
            public_seed in any::<HashValue>(),
            keypair_index in any::<u32>(),
            values in prop::collection::vec(any::<HashValue>(), CHAINS),
            indexes in prop::collection::vec(0..=LAST_INDEX, CHAINS),
        ) {
            let Some(lanes) = Avx2Lanes::detected() else {
                return Ok(());
            };
            let addresses = key(keypair_index);
            let mut plain = TweakableHash::new(HashEngine::new(Sha256Engine::portable()), &public_seed);
            let mut ends = values.clone();
            for ((end, first_index), chain) in ends.iter_mut().zip(&indexes).zip(0..) {
                for hash_index in *first_index..LAST_INDEX {
                    let mut block = f_block(&addresses.chains.with_chain_index(chain), end);
                    crate::tweakable::set_chain_step(&mut block, u32::from(hash_index), &end.clone());
                    let mut output = [[0; 16]];
                    plain.hash_blocks(&[block], &mut output);
                    [*end] = output;
                }
            }
            let expected = plain.compress_values(&addresses.public_key, ends.as_flattened());

            let mut seed_block = [0; 64];
            seed_block[..16].copy_from_slice(&public_seed);
            let mut start_state = crate::sha256_portable::INITIAL_STATE;
            crate::sha256_portable::compress_block(&mut start_state, &seed_block);
            let mut output = [0; 16];
            lanes.run_whole(&start_state, Work::Construction(Construction::KeyFromSignature(
                KeyFromSignature {
                    chains: &addresses.chains,
                    public_key: &addresses.public_key,
                    indexes: &indexes,
                    values: &values,
                    output: &mut output,
                },
            )));
            assert_eq!(output, expected);
        }
    }
}
