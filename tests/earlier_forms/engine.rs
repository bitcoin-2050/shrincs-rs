// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The SHA-256 compression engines, and the counter of every compression they run.
//!
//! An engine compresses one block, or up to [`MAX_LANES`] independent blocks at once.
//! Every call goes through [`HashEngine`], which counts the compressions, so that a
//! measured verification can be checked against the compression counts of BIP 363
//! ("Performance", "Verification").

use std::fmt;

use crate::earlier_forms::sha256_portable::{self, Sha256State};
use crate::earlier_forms::sha256_portable_lanes;
use crate::params::{HASH_SIZE_BYTES, SHA256_BLOCK_SIZE_BYTES, SHA256_DIGEST_SIZE_BYTES};
#[cfg(all(
    feature = "arm-sha2",
    target_arch = "aarch64",
    target_endian = "little"
))]
use crate::sha256_arm_lanes::ArmSha2Lanes;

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
    #[cfg(all(
        feature = "arm-sha2",
        target_arch = "aarch64",
        target_endian = "little"
    ))]
    ArmSha2Lanes(ArmSha2Lanes),
}

/// The name of an engine, for reports and measurements.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sha256EngineName {
    /// FIPS 180-4 in plain Rust: the reference, on every target.
    Portable,
    /// The SHA-2 instructions of 64-bit ARM processors, up to four compressions interleaved:
    /// with the feature `arm-sha2`, on a processor that has them.
    ArmSha2Lanes,
}

impl fmt::Display for Sha256EngineName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Sha256EngineName::Portable => "portable",
            Sha256EngineName::ArmSha2Lanes => "arm-sha2-lanes",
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

    /// The fastest engine on this processor: with the feature `arm-sha2`, the SHA-2 instructions when it
    /// has them; the portable engine otherwise.
    #[must_use]
    pub fn fastest() -> Sha256Engine {
        #[cfg(all(
            feature = "arm-sha2",
            target_arch = "aarch64",
            target_endian = "little"
        ))]
        if let Some(instructions) = ArmSha2Lanes::detected() {
            let kind = EngineKind::ArmSha2Lanes(instructions);
            return Sha256Engine { kind };
        }
        Sha256Engine::portable()
    }

    /// The engine's name.
    #[must_use]
    pub fn name(self) -> Sha256EngineName {
        match self.kind {
            EngineKind::Portable => Sha256EngineName::Portable,
            #[cfg(all(
                feature = "arm-sha2",
                target_arch = "aarch64",
                target_endian = "little"
            ))]
            EngineKind::ArmSha2Lanes(_) => Sha256EngineName::ArmSha2Lanes,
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
    pub(crate) fn new(engine: Sha256Engine) -> HashEngine {
        HashEngine {
            engine,
            compressions: 0,
        }
    }

    /// Compressions run so far.
    pub(crate) fn compressions(&self) -> u64 {
        self.compressions
    }

    /// Compresses `blocks[i]` into `states[i]` for each lane `i`.
    pub(crate) fn compress_lanes<const LANES: usize>(
        &mut self,
        states: &mut [Sha256State; LANES],
        blocks: &[Block; LANES],
    ) {
        const { assert!(LANES >= 1 && LANES <= MAX_LANES) };
        // Lossless: `LANES` is at most 4.
        self.compressions += LANES as u64;
        match self.engine.kind {
            EngineKind::Portable if LANES == 1 => {
                for (state, block) in states.iter_mut().zip(blocks) {
                    sha256_portable::compress_block(state, block);
                }
            }
            EngineKind::Portable => {
                sha256_portable_lanes::compress_lanes(states, std::slice::from_ref(blocks));
            }
            #[cfg(all(
                feature = "arm-sha2",
                target_arch = "aarch64",
                target_endian = "little"
            ))]
            EngineKind::ArmSha2Lanes(instructions) => {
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
        // Lossless: `LANES` is at most 4, and no slice is longer than `u64::MAX` / 4.
        self.compressions += (LANES * block_groups.len()) as u64;
        match self.engine.kind {
            EngineKind::Portable => sha256_portable_lanes::compress_lanes(states, block_groups),
            #[cfg(all(
                feature = "arm-sha2",
                target_arch = "aarch64",
                target_endian = "little"
            ))]
            EngineKind::ArmSha2Lanes(instructions) => {
                instructions.compress_lanes(states, block_groups);
            }
        }
    }

    /// Compresses one block into `state`.
    pub(crate) fn compress_block(&mut self, state: &mut Sha256State, block: &Block) {
        let states = std::array::from_mut(state);
        let blocks = std::array::from_ref(block);
        self.compress_lanes(states, blocks);
    }

    /// Compresses `blocks` into `state`, in order: one message, several blocks.
    pub(crate) fn compress_blocks(&mut self, state: &mut Sha256State, blocks: &[Block]) {
        // Lossless: no slice is longer than `u64::MAX` blocks on a supported target.
        self.compressions += blocks.len() as u64;
        match self.engine.kind {
            EngineKind::Portable => {
                for block in blocks {
                    sha256_portable::compress_block(state, block);
                }
            }
            #[cfg(all(
                feature = "arm-sha2",
                target_arch = "aarch64",
                target_endian = "little"
            ))]
            EngineKind::ArmSha2Lanes(instructions) => {
                let (single_lane_groups, _) = blocks.as_chunks::<1>();
                instructions.compress_lanes(std::array::from_mut(state), single_lane_groups);
            }
        }
    }

    /// For each block, the first 16 bytes of the state that compressing it into
    /// `start_state` gives: the output of every one-block tweakable hash (`F`, `H`, `PRF`,
    /// `H_grind`), whose `pk_seed` block `start_state` has already absorbed. The blocks
    /// are independent, so they run as many lanes at once as the engine allows.
    pub(crate) fn hash_from_state(
        &mut self,
        start_state: &Sha256State,
        blocks: &[Block],
        outputs: &mut [HashValue],
    ) {
        let (block_groups, block_remainder) = blocks.as_chunks::<MAX_LANES>();
        let (output_groups, output_remainder) = outputs.as_chunks_mut::<MAX_LANES>();
        for (block_group, output_group) in block_groups.iter().zip(output_groups) {
            self.hash_lanes_from_state(start_state, block_group, output_group);
        }
        self.hash_remainder_from_state(start_state, block_remainder, output_remainder);
    }

    /// The last zero to three blocks of [`HashEngine::hash_from_state`].
    fn hash_remainder_from_state(
        &mut self,
        start_state: &Sha256State,
        blocks: &[Block],
        outputs: &mut [HashValue],
    ) {
        if let (Ok(three_blocks), Ok(three_outputs)) = (
            <&[Block; 3]>::try_from(blocks),
            <&mut [HashValue; 3]>::try_from(&mut *outputs),
        ) {
            self.hash_lanes_from_state(start_state, three_blocks, three_outputs);
            return;
        }
        if let (Ok(two_blocks), Ok(two_outputs)) = (
            <&[Block; 2]>::try_from(blocks),
            <&mut [HashValue; 2]>::try_from(&mut *outputs),
        ) {
            self.hash_lanes_from_state(start_state, two_blocks, two_outputs);
            return;
        }
        for (block, output) in blocks.iter().zip(outputs) {
            let one_output = std::array::from_mut(output);
            self.hash_lanes_from_state(start_state, std::array::from_ref(block), one_output);
        }
    }

    /// `LANES` one-block hashes from the same state, interleaved.
    fn hash_lanes_from_state<const LANES: usize>(
        &mut self,
        start_state: &Sha256State,
        blocks: &[Block; LANES],
        outputs: &mut [HashValue; LANES],
    ) {
        #[cfg(all(
            feature = "arm-sha2",
            target_arch = "aarch64",
            target_endian = "little"
        ))]
        if let EngineKind::ArmSha2Lanes(instructions) = self.engine.kind {
            // Lossless: `LANES` is at most 4.
            self.compressions += LANES as u64;
            instructions.hash_lanes_from_state(start_state, blocks, outputs);
            return;
        }
        let mut states = [*start_state; LANES];
        self.compress_lanes(&mut states, blocks);
        for (output, state) in outputs.iter_mut().zip(&states) {
            *output = truncated_digest(state);
        }
    }
}

/// The first 16 bytes of a SHA-256 digest: `sha256(...)[:16]` of the BIP.
pub(crate) fn truncate_digest(digest: &[u8; SHA256_DIGEST_SIZE_BYTES]) -> HashValue {
    let mut output = [0; HASH_SIZE_BYTES];
    for (slot, byte) in output.iter_mut().zip(digest) {
        *slot = *byte;
    }
    output
}

/// The first 16 bytes of the digest a state gives: its first four words, big-endian
/// (FIPS 180-4, section 6.2.2, step 4; BIP 363 truncates every tweakable hash to them).
pub(crate) fn truncated_digest(state: &Sha256State) -> HashValue {
    let mut output = [0; HASH_SIZE_BYTES];
    let (output_words, _) = output.as_chunks_mut::<4>();
    for (output_word, state_word) in output_words.iter_mut().zip(state) {
        *output_word = state_word.to_be_bytes();
    }
    output
}
