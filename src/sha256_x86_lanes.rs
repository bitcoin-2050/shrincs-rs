// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! One or two independent SHA-256 compressions at once, interleaved on the SHA instructions of
//! x86-64 processors (SHA-NI).
//!
//! Built only with the feature `x86-sha-ni`, for x86-64. The instructions run only through a value
//! of [`X86ShaNiLanes`], and [`X86ShaNiLanes::detected`] gives one only on a processor that has
//! them. Written from FIPS 180-4 and the description of the instructions in Intel's Software
//! Developer's Manual, volume 2.
//!
//! As in `sha256_arm_lanes.rs`, the only `unsafe` code is two calls: Rust asks for `unsafe` to
//! enter a function marked `#[target_feature]` from one that is not. Loads and stores go through
//! safe lane operations, without pointers.
//!
//! Why interleave: one compression is a chain of 32 dependent `SHA256RNDS2`, so a single
//! compression waits on the latency of the SHA unit; a second one, independent, runs in that
//! time. Two at once and no more: each keeps six vectors (state and schedule), and x86-64 has
//! sixteen.
//!
//! The portable code (`sha256_portable.rs`) stays the reference; the tests of `engine.rs` compare
//! both on arbitrary states and blocks.
//!
//! A vector is named by its 32-bit words from the highest to the lowest, as Intel's manual does:
//! `abef` holds `a` in its highest word and `f` in its lowest.
//!
//! The loops that write go by index: the tools of the machine-checked proofs read no iterator that changes what it goes
//! through.

#![expect(
    unsafe_code,
    reason = "two calls into the instructions, once the processor has said that it has them"
)]
#![expect(
    clippy::indexing_slicing,
    reason = "every loop stops at the length of what it reads and writes"
)]

use std::arch::is_x86_feature_detected;
use std::arch::x86_64::{
    __m128i, _mm_add_epi32, _mm_alignr_epi8, _mm_extract_epi32, _mm_set_epi32, _mm_setzero_si128,
    _mm_sha256msg1_epu32, _mm_sha256msg2_epu32, _mm_sha256rnds2_epu32, _mm_shuffle_epi32,
};

use crate::engine::{Block, HashValue, MAX_LANES, Sha256EngineName};
use crate::params::SHA256_BLOCK_SIZE_BYTES;
use crate::sha256_portable::{ROUND_CONSTANTS, Sha256State, WORD_SIZE_BYTES, block_words};
use crate::whole_work::{Blocks, Work};

/// Words of one vector: one group of instructions runs four rounds.
const WORDS_PER_VECTOR: usize = 4;
/// Bytes of one vector.
const VECTOR_SIZE_BYTES: usize = WORDS_PER_VECTOR * WORD_SIZE_BYTES;
/// A block loads into four vectors.
const VECTORS_PER_BLOCK: usize = SHA256_BLOCK_SIZE_BYTES / VECTOR_SIZE_BYTES;
/// Groups of four rounds that also extend the schedule (rounds 0 to 47); the last four
/// groups only read words already computed (FIPS 180-4, section 6.2.2, step 1).
const SCHEDULE_EXTENSION_GROUPS: usize = 12;
/// The compressions whose rounds are interleaved.
const INTERLEAVED_LANES: usize = 2;
/// `PSHUFD` control `0b00_00_11_10`: moves the two high words down, where the second
/// `SHA256RNDS2` of a group reads its two round inputs.
const HIGH_WORDS_TO_LOW: i32 = 0x0e;
/// `PALIGNR` shift of one word.
const ONE_WORD_BYTES: i32 = 4;
const _: () = assert!(VECTORS_PER_BLOCK * VECTOR_SIZE_BYTES == SHA256_BLOCK_SIZE_BYTES);

/// The SHA instructions of a processor that has them: nothing else makes a value of this type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct X86ShaNiLanes {
    was_detected: (),
}

/// One lane's working vectors: the state in the order the instructions want, and the four
/// schedule vectors.
#[derive(Clone, Copy)]
struct LaneVectors {
    abef: __m128i,
    cdgh: __m128i,
    schedule: [__m128i; VECTORS_PER_BLOCK],
}

impl X86ShaNiLanes {
    /// The name of the engine that runs them.
    pub(crate) const NAME: Sha256EngineName = Sha256EngineName::X86ShaNiLanes;

    /// The instructions, if the processor has them. The standard library asks it once, and
    /// remembers.
    pub(crate) fn detected() -> Option<X86ShaNiLanes> {
        let has_instructions =
            is_x86_feature_detected!("sha") && is_x86_feature_detected!("sse4.1");
        has_instructions.then_some(X86ShaNiLanes { was_detected: () })
    }

    /// For every lane `i`, compresses the blocks `block_groups[0][i]`,
    /// `block_groups[1][i]`, … into `states[i]`, in order, the lanes interleaved two by two.
    pub(crate) fn compress_lanes<const LANES: usize>(
        self,
        states: &mut [Sha256State; LANES],
        block_groups: &[[Block; LANES]],
    ) {
        const { assert!(LANES >= 1 && LANES <= MAX_LANES) };
        let X86ShaNiLanes { was_detected: () } = self;
        // SAFETY: the one precondition of the call is that the processor has `sha` and `sse4.1`, and
        // `self` exists only if it does.
        unsafe { compress_lanes_with_instructions(states, block_groups) }
    }

    /// Does `work` from the state that has absorbed `pk_seed`. Returns the compressions run, or `None` for a work that
    /// this engine leaves to the generic code: it takes blocks alone.
    #[cfg_attr(
        not(feature = "x86-avx2"),
        expect(
            clippy::unnecessary_wraps,
            reason = "another engine does not do every work"
        )
    )]
    pub(crate) fn run_whole(self, start_state: &Sha256State, work: Work<'_>) -> Option<usize> {
        let X86ShaNiLanes { was_detected: () } = self;
        let (blocks, outputs) = match work {
            Work::Blocks(Blocks { blocks, outputs }) => (blocks, outputs),
            #[cfg(feature = "x86-avx2")]
            Work::Construction(_) => return None,
        };
        // SAFETY: the one precondition of the call is that the processor has `sha` and `sse4.1`, and
        // `self` exists only if it does.
        unsafe { hash_blocks_with_instructions(start_state, blocks, outputs) };
        Some(blocks.len())
    }
}

/// [`X86ShaNiLanes::compress_lanes`], on the instructions.
#[target_feature(enable = "sha,sse4.1")]
fn compress_lanes_with_instructions<const LANES: usize>(
    states: &mut [Sha256State; LANES],
    block_groups: &[[Block; LANES]],
) {
    let mut lanes = load_states(states);
    for block_group in block_groups {
        load_blocks(&mut lanes, block_group);
        compress_two_by_two(&mut lanes);
    }
    store_states(&lanes, states);
}

/// One lane for each state, its schedule still empty.
#[target_feature(enable = "sha,sse4.1")]
fn load_states<const LANES: usize>(states: &[Sha256State; LANES]) -> [LaneVectors; LANES] {
    let mut lanes = [LaneVectors::empty(); LANES];
    let mut index = 0;
    while index < LANES {
        (lanes[index].abef, lanes[index].cdgh) = load_state(&states[index]);
        index += 1;
    }
    lanes
}

/// The state of each lane.
#[target_feature(enable = "sha,sse4.1")]
fn store_states<const LANES: usize>(
    lanes: &[LaneVectors; LANES],
    states: &mut [Sha256State; LANES],
) {
    let mut index = 0;
    while index < LANES {
        states[index] = store_state(&lanes[index]);
        index += 1;
    }
}

/// The next block of each lane into its schedule.
#[target_feature(enable = "sha,sse4.1")]
fn load_blocks<const LANES: usize>(lanes: &mut [LaneVectors; LANES], blocks: &[Block; LANES]) {
    let mut index = 0;
    while index < LANES {
        lanes[index].schedule = load_block(&blocks[index]);
        index += 1;
    }
}

/// For each block, the first 16 bytes of the state that compressing it into `start_state` gives: two blocks at once, an
/// odd last one alone. There is one output for each block.
#[target_feature(enable = "sha,sse4.1")]
fn hash_blocks_with_instructions(
    start_state: &Sha256State,
    blocks: &[Block],
    outputs: &mut [HashValue],
) {
    let (block_pairs, last_block) = blocks.as_chunks::<INTERLEAVED_LANES>();
    let (output_pairs, last_output) = outputs.as_chunks_mut::<INTERLEAVED_LANES>();
    let mut pair = 0;
    while pair < block_pairs.len() {
        hash_lanes(start_state, &block_pairs[pair], &mut output_pairs[pair]);
        pair += 1;
    }
    if !last_block.is_empty() {
        hash_lanes(
            start_state,
            std::array::from_ref(&last_block[0]),
            std::array::from_mut(&mut last_output[0]),
        );
    }
}

/// For each lane, the first 16 bytes of the state that compressing its block into `start_state` gives.
#[target_feature(enable = "sha,sse4.1")]
fn hash_lanes<const LANES: usize>(
    start_state: &Sha256State,
    blocks: &[Block; LANES],
    outputs: &mut [HashValue; LANES],
) {
    let (abef, cdgh) = load_state(start_state);
    let start_lane = LaneVectors {
        abef,
        cdgh,
        ..LaneVectors::empty()
    };
    let mut lanes = [start_lane; LANES];
    load_blocks(&mut lanes, blocks);
    compress_loaded_blocks(&mut lanes);
    store_digests(&lanes, outputs);
}

/// The start of the digest of each lane.
#[target_feature(enable = "sha,sse4.1")]
fn store_digests<const LANES: usize>(
    lanes: &[LaneVectors; LANES],
    outputs: &mut [HashValue; LANES],
) {
    let mut index = 0;
    while index < LANES {
        outputs[index] = truncated_digest(&lanes[index]);
        index += 1;
    }
}

/// Every lane's loaded block: the lanes two by two, an odd last lane alone.
#[target_feature(enable = "sha,sse4.1")]
fn compress_two_by_two(lanes: &mut [LaneVectors]) {
    let (lane_pairs, last_lane) = lanes.as_chunks_mut::<INTERLEAVED_LANES>();
    let mut pair = 0;
    while pair < lane_pairs.len() {
        compress_loaded_blocks(&mut lane_pairs[pair]);
        pair += 1;
    }
    if !last_lane.is_empty() {
        let lane = &mut last_lane[0];
        compress_loaded_blocks(std::array::from_mut(lane));
    }
}

/// Section 6.2.2, steps 2 to 4, on every lane's loaded block, the lanes' rounds interleaved.
#[target_feature(enable = "sha,sse4.1")]
fn compress_loaded_blocks<const LANES: usize>(lanes: &mut [LaneVectors; LANES]) {
    let lanes_before_block = *lanes;
    let constant_groups = groups_of_four(&ROUND_CONSTANTS);
    let mut group = 0;
    while group < SCHEDULE_EXTENSION_GROUPS {
        four_rounds_of_each_extending_schedules(lanes, load_words(constant_groups[group]));
        group += 1;
    }
    while group < constant_groups.len() {
        four_rounds_of_each(lanes, load_words(constant_groups[group]));
        group += 1;
    }
    add_lanes_before_block(lanes, &lanes_before_block);
}

/// [`four_rounds_extending_schedule`] on every lane.
#[target_feature(enable = "sha,sse4.1")]
fn four_rounds_of_each_extending_schedules<const LANES: usize>(
    lanes: &mut [LaneVectors; LANES],
    constants: __m128i,
) {
    let mut index = 0;
    while index < LANES {
        four_rounds_extending_schedule(&mut lanes[index], constants);
        index += 1;
    }
}

/// [`four_rounds`] on every lane.
#[target_feature(enable = "sha,sse4.1")]
fn four_rounds_of_each<const LANES: usize>(lanes: &mut [LaneVectors; LANES], constants: __m128i) {
    let mut index = 0;
    while index < LANES {
        four_rounds(&mut lanes[index], constants);
        index += 1;
    }
}

/// Section 6.2.2, step 4, on every lane: the state from before the block is added.
#[target_feature(enable = "sse2")]
fn add_lanes_before_block<const LANES: usize>(
    lanes: &mut [LaneVectors; LANES],
    lanes_before_block: &[LaneVectors; LANES],
) {
    let mut index = 0;
    while index < LANES {
        let lane = &mut lanes[index];
        let lane_before = &lanes_before_block[index];
        lane.abef = _mm_add_epi32(lane.abef, lane_before.abef);
        lane.cdgh = _mm_add_epi32(lane.cdgh, lane_before.cdgh);
        index += 1;
    }
}

impl LaneVectors {
    /// Placeholder lanes, overwritten before any use.
    #[target_feature(enable = "sse2")]
    fn empty() -> LaneVectors {
        LaneVectors {
            abef: _mm_setzero_si128(),
            cdgh: _mm_setzero_si128(),
            schedule: [_mm_setzero_si128(); VECTORS_PER_BLOCK],
        }
    }
}

/// Four rounds, then the next four schedule words: `SHA256MSG1` adds `σ0`, the shifted vector is
/// `W_t-7`, `SHA256MSG2` adds `σ1`.
#[target_feature(enable = "sha,sse4.1")]
fn four_rounds_extending_schedule(lane: &mut LaneVectors, constants: __m128i) {
    let [current, second, third, fourth] = lane.schedule;
    four_rounds(lane, constants);
    let with_sigma_zero = _mm_sha256msg1_epu32(current, second);
    let seven_back = _mm_alignr_epi8::<ONE_WORD_BYTES>(fourth, third);
    let with_seven_back = _mm_add_epi32(with_sigma_zero, seven_back);
    let next_words = _mm_sha256msg2_epu32(with_seven_back, fourth);
    lane.schedule = [second, third, fourth, next_words];
}

/// Four rounds on the first schedule vector, which then moves to the back. `SHA256RNDS2` runs two
/// rounds on the two low words of its input, and gives the new `abef`; the old one is the new
/// `cdgh`.
#[target_feature(enable = "sha,sse4.1")]
fn four_rounds(lane: &mut LaneVectors, constants: __m128i) {
    let [current, second, third, fourth] = lane.schedule;
    let round_input = _mm_add_epi32(current, constants);
    let abef_after_two = _mm_sha256rnds2_epu32(lane.cdgh, lane.abef, round_input);
    let last_round_input = _mm_shuffle_epi32::<HIGH_WORDS_TO_LOW>(round_input);
    lane.abef = _mm_sha256rnds2_epu32(lane.abef, abef_after_two, last_round_input);
    lane.cdgh = abef_after_two;
    lane.schedule = [second, third, fourth, current];
}

/// The 16 message words of a block, read big-endian, as four vectors.
#[target_feature(enable = "sse2")]
fn load_block(block: &Block) -> [__m128i; VECTORS_PER_BLOCK] {
    let words = block_words(block);
    let word_groups = groups_of_four(&words);
    let mut vectors = [_mm_setzero_si128(); VECTORS_PER_BLOCK];
    let mut index = 0;
    while index < VECTORS_PER_BLOCK {
        vectors[index] = load_words(word_groups[index]);
        index += 1;
    }
    vectors
}

/// Words by fours, as many as a vector holds. Their number is a multiple of four.
fn groups_of_four(words: &[u32]) -> &[[u32; WORDS_PER_VECTOR]] {
    let (groups, _) = words.as_chunks::<WORDS_PER_VECTOR>();
    groups
}

/// Four words into one vector, the first in the lowest place.
#[target_feature(enable = "sse2")]
fn load_words(words: [u32; WORDS_PER_VECTOR]) -> __m128i {
    let [lowest, second, third, highest] = words;
    _mm_set_epi32(
        highest.cast_signed(),
        third.cast_signed(),
        second.cast_signed(),
        lowest.cast_signed(),
    )
}

/// The four words of a vector, the one in the lowest place first.
#[target_feature(enable = "sse4.1")]
fn store_words(vector: __m128i) -> [u32; WORDS_PER_VECTOR] {
    [
        _mm_extract_epi32::<0>(vector).cast_unsigned(),
        _mm_extract_epi32::<1>(vector).cast_unsigned(),
        _mm_extract_epi32::<2>(vector).cast_unsigned(),
        _mm_extract_epi32::<3>(vector).cast_unsigned(),
    ]
}

/// The state as the two vectors the instructions use: `abef` and `cdgh`.
#[target_feature(enable = "sse2")]
fn load_state(state: &Sha256State) -> (__m128i, __m128i) {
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
    let abef = load_words([word_f, word_e, word_b, word_a]);
    let cdgh = load_words([word_h, word_g, word_d, word_c]);
    (abef, cdgh)
}

/// The two vectors of a lane back into the state, `a` to `h`.
#[target_feature(enable = "sse4.1")]
fn store_state(lane: &LaneVectors) -> Sha256State {
    let [word_f, word_e, word_b, word_a] = store_words(lane.abef);
    let [word_h, word_g, word_d, word_c] = store_words(lane.cdgh);
    [
        word_a, word_b, word_c, word_d, word_e, word_f, word_g, word_h,
    ]
}

/// The first four words of a lane's state as 16 bytes, each word big-endian: the start of a
/// digest.
#[target_feature(enable = "sse4.1")]
fn truncated_digest(lane: &LaneVectors) -> HashValue {
    crate::engine::truncated_digest(&store_state(lane))
}
