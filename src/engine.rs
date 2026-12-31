// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The SHA-256 compression engines, and the counter of every compression they run.
//!
//! An engine compresses one block, or up to [`MAX_LANES`] independent blocks at once.
//! Every call goes through [`HashEngine`], which counts the compressions, so that a
//! measured verification can be checked against the compression counts of BIP 363
//! ("Performance", "Verification").

use std::fmt;

#[cfg(any(feature = "arm-sha2", feature = "x86-sha-ni"))]
use crate::instruction_lanes::{self, InstructionLanes};
use crate::params::{HASH_SIZE_BYTES, SHA256_BLOCK_SIZE_BYTES, SHA256_DIGEST_SIZE_BYTES};
use crate::sha256_portable::{self, Sha256State, WORD_SIZE_BYTES};
use crate::sha256_portable_lanes;
#[cfg(any(feature = "arm-sha2", feature = "x86-sha-ni"))]
use crate::whole_work::{Blocks, Work};

/// One SHA-256 block.
pub(crate) type Block = [u8; SHA256_BLOCK_SIZE_BYTES];
/// A 16-byte hash value: a chain value, a tree node, a root (`n` of FIPS 205).
pub(crate) type HashValue = [u8; HASH_SIZE_BYTES];

/// The most independent compressions an engine runs in one call. Each lane of the ARM
/// engine (`sha256_arm_lanes.rs`) holds eight vectors (state, saved state, four schedule
/// vectors): four lanes fill the 32 NEON registers without spilling, and a fifth would spill
/// some of them to memory. The portable engine runs the lanes one after the other.
pub(crate) const MAX_LANES: usize = 4;

/// Which SHA-256 compression a verifier or a signer runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sha256Engine {
    kind: EngineKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EngineKind {
    Portable,
    #[cfg(any(feature = "arm-sha2", feature = "x86-sha-ni"))]
    Instructions(InstructionLanes),
}

/// The name of an engine, for reports and measurements.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sha256EngineName {
    /// FIPS 180-4 in plain Rust: the reference, on every target.
    Portable,
    /// The SHA-2 instructions of 64-bit ARM processors, up to four compressions interleaved: with the
    /// feature `arm-sha2`, on a processor that has them.
    ArmSha2Lanes,
    /// The SHA instructions of x86-64 processors, up to two compressions interleaved: with the
    /// feature `x86-sha-ni`, on a processor that has them (`sha` and `sse4.1`).
    X86ShaNiLanes,
    /// The AVX2 instructions of x86-64 processors, eight compressions at once: with the feature
    /// `x86-avx2`, on a processor that has them and not the SHA ones.
    X86Avx2Lanes,
}

impl fmt::Display for Sha256EngineName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Sha256EngineName::Portable => "portable",
            Sha256EngineName::ArmSha2Lanes => "arm-sha2-lanes",
            Sha256EngineName::X86ShaNiLanes => "x86-sha-ni-lanes",
            Sha256EngineName::X86Avx2Lanes => "x86-avx2-lanes",
        };
        formatter.write_str(name)
    }
}

impl Sha256Engine {
    /// The portable engine: available everywhere, the reference of the others.
    #[must_use]
    pub fn portable() -> Sha256Engine {
        Sha256Engine {
            kind: EngineKind::Portable,
        }
    }

    /// The fastest engine on this processor: the SHA-2 instructions if it has them, with the feature
    /// `arm-sha2` or `x86-sha-ni`; else AVX2 if it has it, with the feature `x86-avx2`; the portable engine
    /// otherwise. The processor is asked at run time.
    #[must_use]
    pub fn fastest() -> Sha256Engine {
        #[cfg(any(feature = "arm-sha2", feature = "x86-sha-ni"))]
        if let Some(instructions) = instruction_lanes::available() {
            let kind = EngineKind::Instructions(instructions);
            return Sha256Engine { kind };
        }
        Sha256Engine::portable()
    }

    /// The engine's name.
    #[must_use]
    pub fn name(self) -> Sha256EngineName {
        match self.kind {
            EngineKind::Portable => Sha256EngineName::Portable,
            #[cfg(any(feature = "arm-sha2", feature = "x86-sha-ni"))]
            EngineKind::Instructions(instructions) => instruction_lanes::name_of(instructions),
        }
    }
}

/// An engine and the number of compressions it ran.
#[derive(Debug, Clone)]
pub(crate) struct HashEngine {
    engine: Sha256Engine,
    compressions: u64,
}

impl HashEngine {
    pub(crate) fn new(sha256_engine: Sha256Engine) -> HashEngine {
        HashEngine {
            engine: sha256_engine,
            compressions: 0,
        }
    }

    /// Compressions run so far.
    pub(crate) fn compressions(&self) -> u64 {
        self.compressions
    }

    /// The same engine, before any compression: for another thread, whose count is added to this one.
    #[cfg(feature = "parallel")]
    pub(crate) fn with_no_compression_counted(&self) -> HashEngine {
        HashEngine::new(self.engine)
    }

    /// Adds the compressions that another thread has run.
    #[cfg(feature = "parallel")]
    pub(crate) fn count_compressions(&mut self, compressions: u64) {
        self.compressions = self.compressions.wrapping_add(compressions);
    }

    /// Compresses `blocks[i]` into `states[i]` for each lane `i`: one group of
    /// [`HashEngine::compress_lane_sequences`], for the tests that compare the engines.
    #[cfg(test)]
    pub(crate) fn compress_lanes<const LANES: usize>(
        &mut self,
        states: &mut [Sha256State; LANES],
        blocks: &[Block; LANES],
    ) {
        const { assert!(LANES >= 1 && LANES <= MAX_LANES) };
        self.count(LANES);
        match self.engine.kind {
            EngineKind::Portable if LANES == 1 => {
                for (state, block) in states.iter_mut().zip(blocks) {
                    sha256_portable::compress_block(state, block);
                }
            }
            EngineKind::Portable => {
                sha256_portable_lanes::compress_lanes(states, std::slice::from_ref(blocks));
            }
            #[cfg(any(feature = "arm-sha2", feature = "x86-sha-ni"))]
            EngineKind::Instructions(instructions) => {
                instructions.compress_lanes(states, std::slice::from_ref(blocks));
            }
        }
    }

    /// For each lane `i`, compresses `block_groups[0][i]`, `block_groups[1][i]`, … into
    /// `states[i]`, in order: `LANES` messages of the same length, interleaved.
    pub(crate) fn compress_lane_sequences<const LANES: usize>(
        &mut self,
        states: &mut [Sha256State; LANES],
        block_groups: &[[Block; LANES]],
    ) {
        const { assert!(LANES >= 1 && LANES <= MAX_LANES) };
        self.count(LANES * block_groups.len());
        match self.engine.kind {
            EngineKind::Portable => sha256_portable_lanes::compress_lanes(states, block_groups),
            #[cfg(any(feature = "arm-sha2", feature = "x86-sha-ni"))]
            EngineKind::Instructions(instructions) => {
                instructions.compress_lanes(states, block_groups);
            }
        }
    }

    /// Compresses one block into `state`.
    pub(crate) fn compress_block(&mut self, state: &mut Sha256State, block: &Block) {
        self.count(1);
        match self.engine.kind {
            EngineKind::Portable => sha256_portable::compress_block(state, block),
            #[cfg(any(feature = "arm-sha2", feature = "x86-sha-ni"))]
            EngineKind::Instructions(instructions) => {
                let one_block_group = std::slice::from_ref(std::array::from_ref(block));
                instructions.compress_lanes(std::array::from_mut(state), one_block_group);
            }
        }
    }

    /// Compresses the whole blocks of `data` from `position` on into `state`, in order: one
    /// message. Returns the position after them, less than a block from the end of `data`.
    pub(crate) fn compress_whole_blocks(
        &mut self,
        state: &mut Sha256State,
        data: &[u8],
        position: usize,
    ) -> usize {
        match self.engine.kind {
            EngineKind::Portable => self.compress_whole_blocks_portable(state, data, position),
            #[cfg(any(feature = "arm-sha2", feature = "x86-sha-ni"))]
            EngineKind::Instructions(instructions) => {
                let (_, remaining) = data.split_at(position);
                let (blocks, _) = remaining.as_chunks::<SHA256_BLOCK_SIZE_BYTES>();
                let (one_block_groups, _) = blocks.as_chunks::<1>();
                self.count(blocks.len());
                instructions.compress_lanes(std::array::from_mut(state), one_block_groups);
                position + blocks.len() * SHA256_BLOCK_SIZE_BYTES
            }
        }
    }

    /// The portable engine's [`HashEngine::compress_whole_blocks`].
    #[expect(
        clippy::indexing_slicing,
        reason = "the loop goes on while a whole block remains"
    )]
    fn compress_whole_blocks_portable(
        &mut self,
        state: &mut Sha256State,
        data: &[u8],
        mut position: usize,
    ) -> usize {
        while data.len() - position >= SHA256_BLOCK_SIZE_BYTES {
            let block_end = position + SHA256_BLOCK_SIZE_BYTES;
            // The slice is a block long: the conversion never fails.
            if let Ok(block) = <&Block>::try_from(&data[position..block_end]) {
                sha256_portable::compress_block(state, block);
                self.count(1);
            }
            position = block_end;
        }
        position
    }

    /// Counts `compression_count` more compressions. The sum never wraps: a computer does not run
    /// `2**64` of them.
    fn count(&mut self, compression_count: usize) {
        // Lossless: `usize` is at most 64 bits on every supported target.
        self.compressions = self.compressions.wrapping_add(compression_count as u64);
    }

    /// For each block, the first 16 bytes of the state that compressing it into
    /// `start_state` gives: the output of every one-block tweakable hash (`F`, `H`, `PRF`,
    /// `H_grind`), whose `pk_seed` block `start_state` has already absorbed. The blocks
    /// are independent, so they run as many lanes at once as the engine allows. There is one
    /// output for each block.
    pub(crate) fn hash_from_state(
        &mut self,
        start_state: &Sha256State,
        blocks: &[Block],
        outputs: &mut [HashValue],
    ) {
        match self.engine.kind {
            EngineKind::Portable => self.hash_from_state_portable(start_state, blocks, outputs),
            #[cfg(any(feature = "arm-sha2", feature = "x86-sha-ni"))]
            EngineKind::Instructions(_) => {
                self.does_whole(start_state, Work::Blocks(Blocks { blocks, outputs }));
            }
        }
    }

    /// [`HashEngine::hash_from_state`] for one block.
    pub(crate) fn hash_block_from_state(
        &mut self,
        start_state: &Sha256State,
        block: &Block,
    ) -> HashValue {
        self.count(1);
        match self.engine.kind {
            EngineKind::Portable => {
                let mut state = *start_state;
                sha256_portable::compress_block(&mut state, block);
                truncated_digest(&state)
            }
            #[cfg(any(feature = "arm-sha2", feature = "x86-sha-ni"))]
            EngineKind::Instructions(instructions) => {
                let mut output = [0; HASH_SIZE_BYTES];
                let one_block = Blocks {
                    blocks: std::slice::from_ref(block),
                    outputs: std::slice::from_mut(&mut output),
                };
                instructions.run_whole(start_state, Work::Blocks(one_block));
                output
            }
        }
    }

    /// Does `work` whole, if this engine can; answers whether it did.
    #[cfg(any(feature = "arm-sha2", feature = "x86-sha-ni"))]
    pub(crate) fn does_whole(&mut self, start_state: &Sha256State, work: Work<'_>) -> bool {
        let EngineKind::Instructions(instructions) = self.engine.kind else {
            return false;
        };
        let Some(compressions) = instructions.run_whole(start_state, work) else {
            return false;
        };
        self.count(compressions);
        true
    }

    /// The portable engine's [`HashEngine::hash_from_state`]: two blocks at once, an odd last one
    /// alone.
    #[expect(
        clippy::indexing_slicing,
        reason = "the loop goes on while two blocks remain, and there is one output for each block"
    )]
    fn hash_from_state_portable(
        &mut self,
        start_state: &Sha256State,
        blocks: &[Block],
        outputs: &mut [HashValue],
    ) {
        self.count(blocks.len());
        let mut done = 0;
        while blocks.len() - done >= 2 {
            let mut states = [*start_state, *start_state];
            // The slice holds two blocks: the conversion never fails.
            if let Ok(block_pair) = <&[Block; 2]>::try_from(&blocks[done..done + 2]) {
                sha256_portable::compress_two_blocks(&mut states, block_pair);
            }
            outputs[done] = truncated_digest(&states[0]);
            outputs[done + 1] = truncated_digest(&states[1]);
            done += 2;
        }
        if done < blocks.len() {
            let mut state = *start_state;
            sha256_portable::compress_block(&mut state, &blocks[done]);
            outputs[done] = truncated_digest(&state);
        }
    }
}

/// The first 16 bytes of a SHA-256 digest: `sha256(...)[:16]` of the BIP.
pub(crate) fn truncate_digest(digest: &[u8; SHA256_DIGEST_SIZE_BYTES]) -> HashValue {
    let mut output = [0; HASH_SIZE_BYTES];
    output.copy_from_slice(&digest[..HASH_SIZE_BYTES]);
    output
}

/// The first 16 bytes of the digest a state gives: its first four words, big-endian
/// (FIPS 180-4, section 6.2.2, step 4; BIP 363 truncates every tweakable hash to them).
#[expect(
    clippy::indexing_slicing,
    reason = "four words of four bytes: every index is inside"
)]
pub(crate) fn truncated_digest(state: &Sha256State) -> HashValue {
    let mut output = [0; HASH_SIZE_BYTES];
    let mut word = 0;
    while word < HASH_SIZE_BYTES / WORD_SIZE_BYTES {
        let first_byte = WORD_SIZE_BYTES * word;
        output[first_byte..first_byte + WORD_SIZE_BYTES]
            .copy_from_slice(&state[word].to_be_bytes());
        word += 1;
    }
    output
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{ProptestConfig, any, prop, proptest};

    use super::{Block, HashEngine, MAX_LANES, Sha256Engine, truncated_digest};
    use crate::sha256_portable::{self, Sha256State};
    use crate::sha256_stream::tests::every_engine;

    impl HashEngine {
        /// The blocks of one message, given as blocks.
        fn compress_blocks(&mut self, state: &mut Sha256State, blocks: &[Block]) {
            let end = self.compress_whole_blocks(state, blocks.as_flattened(), 0);
            assert_eq!(end, blocks.as_flattened().len());
        }
    }

    fn portable_states<const LANES: usize>(
        start_states: [Sha256State; LANES],
        blocks: &[Block; LANES],
    ) -> [Sha256State; LANES] {
        let mut states = start_states;
        for (state, block) in states.iter_mut().zip(blocks) {
            sha256_portable::compress_block(state, block);
        }
        states
    }

    fn check_lanes<const LANES: usize>(start_states: &[Sha256State], blocks: &[Block]) {
        let start: [Sha256State; LANES] = start_states[..LANES].try_into().unwrap();
        let lane_blocks: [Block; LANES] = blocks[..LANES].try_into().unwrap();
        let expected = portable_states(start, &lane_blocks);
        for engine in every_engine() {
            let mut states = start;
            HashEngine::new(engine).compress_lanes(&mut states, &lane_blocks);
            assert_eq!(states, expected, "{} with {LANES} lanes", engine.name());
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        /// Any states, not only those reachable from the initial value, and every lane
        /// count: every engine agrees with the portable compression.
        #[test]
        fn derived_every_lane_count_matches_the_portable_compression(
            start_states in prop::collection::vec(any::<[u32; 8]>(), MAX_LANES),
            block_bytes in prop::collection::vec(any::<u8>(), 64 * MAX_LANES),
        ) {
            let blocks: Vec<Block> = block_bytes.as_chunks::<64>().0.to_vec();
            check_lanes::<1>(&start_states, &blocks);
            check_lanes::<2>(&start_states, &blocks);
            check_lanes::<3>(&start_states, &blocks);
            check_lanes::<4>(&start_states, &blocks);
        }

        /// A batch of any size from one state: as many compressions as blocks, each
        /// output the truncated digest of its own block.
        #[test]
        fn derived_batches_of_any_size_hash_each_block_once(
            start_state in any::<[u32; 8]>(),
            block_bytes in prop::collection::vec(any::<u8>(), 0..64 * 11),
        ) {
            let blocks = block_bytes.as_chunks::<64>().0;
            for engine in every_engine() {
                let mut hashing = HashEngine::new(engine);
                let mut outputs = vec![[0; 16]; blocks.len()];
                hashing.hash_from_state(&start_state, blocks, &mut outputs);
                assert_eq!(hashing.compressions(), blocks.len() as u64);
                for (output, block) in outputs.iter().zip(blocks) {
                    let mut state = start_state;
                    sha256_portable::compress_block(&mut state, block);
                    assert_eq!(*output, truncated_digest(&state));
                }
            }
        }

        /// Several blocks of one message: the sequence call equals block after block.
        #[test]
        fn inverse_block_sequence_equals_one_block_at_a_time(
            start_state in any::<[u32; 8]>(),
            block_bytes in prop::collection::vec(any::<u8>(), 0..64 * 6),
        ) {
            let blocks = block_bytes.as_chunks::<64>().0;
            for engine in every_engine() {
                let mut sequence_state = start_state;
                HashEngine::new(engine).compress_blocks(&mut sequence_state, blocks);
                let mut one_at_a_time = start_state;
                for block in blocks {
                    HashEngine::new(engine).compress_block(&mut one_at_a_time, block);
                }
                assert_eq!(sequence_state, one_at_a_time);
            }
        }
    }

    /// An empty batch compresses nothing.
    #[test]
    fn neutral_empty_batch_compresses_nothing() {
        let mut hashing = HashEngine::new(Sha256Engine::fastest());
        hashing.hash_from_state(&[0; 8], &[], &mut []);
        hashing.compress_blocks(&mut [0; 8], &[]);
        assert_eq!(hashing.compressions(), 0);
    }
}
