// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Several independent SHA-256 compressions at once, interleaved on the SHA-2 instructions of
//! 64-bit ARM processors.
//!
//! Built only with the feature `arm-sha2`, for a 64-bit ARM processor. The instructions run only
//! through a value of [`ArmSha2Lanes`], and [`ArmSha2Lanes::detected`] gives one only on a processor
//! that has them. Written from FIPS 180-4 and the Arm instruction descriptions.
//!
//! The only `unsafe` code of this build is here, two calls: Rust asks for `unsafe` to enter a
//! function marked `#[target_feature]` from one that is not. Loads and stores go through safe lane
//! operations, without pointers.
//!
//! Why interleave: one compression is a chain of 16 dependent `SHA256H`/`SHA256H2` pairs,
//! so a single compression waits on the latency of the SHA unit. The chains, trees and
//! hypertree layers of SHRINCS give many independent compressions; issuing the rounds of
//! up to four of them side by side keeps the unit busy.
//!
//! The portable code (`sha256_portable.rs`) stays the reference; the tests of `engine.rs` compare
//! both on arbitrary states and blocks, and the fuzz target `verify_engines` on whole
//! verifications.
//!
//! Little-endian only: a vector is built from two 64-bit halves whose low 32 bits are lane 0.
//!
//! The loops go by index: the tools of the machine-checked proofs do not read iterators.

#![expect(
    unsafe_code,
    reason = "two calls into the instructions, once the processor has said that it has them"
)]
#![expect(
    clippy::indexing_slicing,
    reason = "every loop stops at the length of what it reads and writes"
)]

use std::arch::aarch64::{
    uint32x4_t, vaddq_u32, vcombine_u32, vcreate_u32, vdupq_n_u32, vgetq_lane_u32, vsha256h2q_u32,
    vsha256hq_u32, vsha256su0q_u32, vsha256su1q_u32,
};
use std::arch::is_aarch64_feature_detected;

use crate::arm_tweakable;
use crate::arm_vectors::whole_chunks;
use crate::engine::{Block, MAX_LANES, Sha256EngineName};
use crate::params::SHA256_BLOCK_SIZE_BYTES;
use crate::sha256_portable::{ROUND_CONSTANTS, Sha256State, WORD_SIZE_BYTES, block_words};
use crate::whole_work::Work;

// Every aarch64 target of `std` enables NEON.
const _: () = assert!(cfg!(target_feature = "neon"));

/// Words of one NEON vector: one group of instructions runs four rounds.
const WORDS_PER_VECTOR: usize = 4;
/// Bytes of one NEON vector.
const VECTOR_SIZE_BYTES: usize = WORDS_PER_VECTOR * WORD_SIZE_BYTES;
/// A block loads into four vectors.
const VECTORS_PER_BLOCK: usize = SHA256_BLOCK_SIZE_BYTES / VECTOR_SIZE_BYTES;
/// Groups of four rounds that also extend the schedule (rounds 0 to 47); the last four
/// groups only read words already computed (FIPS 180-4, section 6.2.2, step 1).
const SCHEDULE_EXTENSION_GROUPS: usize = 12;
/// Bits of a 32-bit lane, to place the second lane of a 64-bit half.
const BITS_PER_LANE: u32 = 32;
const _: () = assert!(VECTORS_PER_BLOCK * VECTOR_SIZE_BYTES == SHA256_BLOCK_SIZE_BYTES);

/// The SHA-2 instructions of a processor that has them: nothing else makes a value of this type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ArmSha2Lanes {
    was_detected: (),
}

/// One lane's working vectors: `a b c d`, `e f g h`, and the four schedule vectors.
#[derive(Clone, Copy)]
struct LaneVectors {
    abcd: uint32x4_t,
    efgh: uint32x4_t,
    schedule: [uint32x4_t; VECTORS_PER_BLOCK],
}

impl ArmSha2Lanes {
    /// The name of the engine that runs them.
    pub(crate) const NAME: Sha256EngineName = Sha256EngineName::ArmSha2Lanes;

    /// The instructions, if the processor has them. The standard library asks it once, and
    /// remembers.
    pub(crate) fn detected() -> Option<ArmSha2Lanes> {
        is_aarch64_feature_detected!("sha2").then_some(ArmSha2Lanes { was_detected: () })
    }

    /// For every lane `i`, compresses the blocks `block_groups[0][i]`,
    /// `block_groups[1][i]`, … into `states[i]`, in order, all lanes interleaved. The
    /// states stay in registers from one group to the next.
    pub(crate) fn compress_lanes<const LANES: usize>(
        self,
        states: &mut [Sha256State; LANES],
        block_groups: &[[Block; LANES]],
    ) {
        const { assert!(LANES >= 1 && LANES <= MAX_LANES) };
        let ArmSha2Lanes { was_detected: () } = self;
        // SAFETY: the one precondition of the call is that the processor has `sha2`, and `self` exists
        // only if it does.
        unsafe { compress_lanes_with_instructions(states, block_groups) }
    }

    /// Does `work` whole, from the state that has absorbed `pk_seed` (`arm_tweakable.rs`). Returns the compressions
    /// run, or `None` for a work that this engine leaves to the generic code: there is none.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "another engine does not do every work"
    )]
    pub(crate) fn run_whole(self, start_state: &Sha256State, work: Work<'_>) -> Option<usize> {
        let ArmSha2Lanes { was_detected: () } = self;
        // SAFETY: the one precondition of the call is that the processor has `sha2`, and `self` exists
        // only if it does.
        Some(unsafe { arm_tweakable::run(start_state, work) })
    }
}

/// [`ArmSha2Lanes::compress_lanes`], on the instructions.
#[target_feature(enable = "sha2")]
fn compress_lanes_with_instructions<const LANES: usize>(
    states: &mut [Sha256State; LANES],
    block_groups: &[[Block; LANES]],
) {
    let mut lanes = load_states(states);
    let mut group = 0;
    while group < block_groups.len() {
        load_blocks(&mut lanes, &block_groups[group]);
        compress_loaded_blocks(&mut lanes);
        group += 1;
    }
    store_states(&lanes, states);
}

/// One lane for each state, its schedule still empty.
#[target_feature(enable = "sha2")]
fn load_states<const LANES: usize>(states: &[Sha256State; LANES]) -> [LaneVectors; LANES] {
    let mut lanes = [LaneVectors::empty(); LANES];
    let mut lane = 0;
    while lane < LANES {
        (lanes[lane].abcd, lanes[lane].efgh) = load_state(&states[lane]);
        lane += 1;
    }
    lanes
}

/// The next block of each lane into its schedule.
#[target_feature(enable = "sha2")]
fn load_blocks<const LANES: usize>(lanes: &mut [LaneVectors; LANES], blocks: &[Block; LANES]) {
    let mut lane = 0;
    while lane < LANES {
        lanes[lane].schedule = load_block(&blocks[lane]);
        lane += 1;
    }
}

/// The state of each lane.
#[target_feature(enable = "sha2")]
fn store_states<const LANES: usize>(
    lanes: &[LaneVectors; LANES],
    states: &mut [Sha256State; LANES],
) {
    let mut lane = 0;
    while lane < LANES {
        states[lane] = store_state(lanes[lane].abcd, lanes[lane].efgh);
        lane += 1;
    }
}

/// Section 6.2.2, steps 2 to 4, on every lane's loaded block.
#[target_feature(enable = "sha2")]
fn compress_loaded_blocks<const LANES: usize>(lanes: &mut [LaneVectors; LANES]) {
    let lanes_before_block = *lanes;
    let constant_groups = whole_chunks::<u32, WORDS_PER_VECTOR>(&ROUND_CONSTANTS);
    let mut group = 0;
    while group < SCHEDULE_EXTENSION_GROUPS {
        let constants = load_words(constant_groups[group]);
        let mut lane = 0;
        while lane < LANES {
            four_rounds_extending_schedule(&mut lanes[lane], constants);
            lane += 1;
        }
        group += 1;
    }
    while group < constant_groups.len() {
        let constants = load_words(constant_groups[group]);
        let mut lane = 0;
        while lane < LANES {
            four_rounds(&mut lanes[lane], constants);
            lane += 1;
        }
        group += 1;
    }
    let mut lane = 0;
    while lane < LANES {
        lanes[lane].abcd = vaddq_u32(lanes[lane].abcd, lanes_before_block[lane].abcd);
        lanes[lane].efgh = vaddq_u32(lanes[lane].efgh, lanes_before_block[lane].efgh);
        lane += 1;
    }
}

impl LaneVectors {
    /// Placeholder lanes, overwritten before any use.
    #[target_feature(enable = "sha2")]
    fn empty() -> LaneVectors {
        LaneVectors {
            abcd: vdupq_n_u32(0),
            efgh: vdupq_n_u32(0),
            schedule: [vdupq_n_u32(0); VECTORS_PER_BLOCK],
        }
    }
}

/// Four rounds, then the next four schedule words: `SHA256SU0` adds `σ0`, `SHA256SU1`
/// adds `W_t-7` and `σ1`.
#[target_feature(enable = "sha2")]
fn four_rounds_extending_schedule(lane: &mut LaneVectors, constants: uint32x4_t) {
    let [current, second, third, fourth] = lane.schedule;
    four_rounds(lane, constants);
    let with_sigma_zero = vsha256su0q_u32(current, second);
    let next_words = vsha256su1q_u32(with_sigma_zero, third, fourth);
    lane.schedule = [second, third, fourth, next_words];
}

/// Four rounds on the first schedule vector, which then moves to the back. `SHA256H`
/// needs the `abcd` from before the rounds, kept aside for `SHA256H2`.
#[target_feature(enable = "sha2")]
fn four_rounds(lane: &mut LaneVectors, constants: uint32x4_t) {
    let [current, second, third, fourth] = lane.schedule;
    let round_input = vaddq_u32(current, constants);
    let abcd_after = vsha256hq_u32(lane.abcd, lane.efgh, round_input);
    lane.efgh = vsha256h2q_u32(lane.efgh, lane.abcd, round_input);
    lane.abcd = abcd_after;
    lane.schedule = [second, third, fourth, current];
}

/// The 16 message words of a block, read big-endian, as four vectors.
#[target_feature(enable = "sha2")]
fn load_block(block: &Block) -> [uint32x4_t; VECTORS_PER_BLOCK] {
    let words = block_words(block);
    let word_groups = whole_chunks::<u32, WORDS_PER_VECTOR>(&words);
    let mut vectors = [vdupq_n_u32(0); VECTORS_PER_BLOCK];
    let mut group = 0;
    while group < VECTORS_PER_BLOCK {
        vectors[group] = load_words(word_groups[group]);
        group += 1;
    }
    vectors
}

/// Four words into one vector, lane 0 first: two 64-bit halves, lane 0 in the low bits of the
/// first.
#[target_feature(enable = "sha2")]
fn load_words(words: [u32; WORDS_PER_VECTOR]) -> uint32x4_t {
    let [lane_0, lane_1, lane_2, lane_3] = words;
    let low_half = u64::from(lane_0) | (u64::from(lane_1) << BITS_PER_LANE);
    let high_half = u64::from(lane_2) | (u64::from(lane_3) << BITS_PER_LANE);
    vcombine_u32(vcreate_u32(low_half), vcreate_u32(high_half))
}

/// The four words of a vector, lane 0 first.
#[target_feature(enable = "sha2")]
fn store_words(vector: uint32x4_t) -> [u32; WORDS_PER_VECTOR] {
    [
        vgetq_lane_u32::<0>(vector),
        vgetq_lane_u32::<1>(vector),
        vgetq_lane_u32::<2>(vector),
        vgetq_lane_u32::<3>(vector),
    ]
}

/// The state as the two vectors the instructions use: `a b c d` and `e f g h`.
#[target_feature(enable = "sha2")]
fn load_state(state: &Sha256State) -> (uint32x4_t, uint32x4_t) {
    let [
        word_a,
        word_b,
        word_c,
        word_d,
        word_e,
        word_f,
        word_g,
        word_h,
    ] = *state;
    (
        load_words([word_a, word_b, word_c, word_d]),
        load_words([word_e, word_f, word_g, word_h]),
    )
}

/// The two vectors back into the state, `a` to `h`.
#[target_feature(enable = "sha2")]
fn store_state(abcd: uint32x4_t, efgh: uint32x4_t) -> Sha256State {
    let [word_a, word_b, word_c, word_d] = store_words(abcd);
    let [word_e, word_f, word_g, word_h] = store_words(efgh);
    [
        word_a, word_b, word_c, word_d, word_e, word_f, word_g, word_h,
    ]
}
