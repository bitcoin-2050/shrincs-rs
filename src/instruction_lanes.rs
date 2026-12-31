// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The SHA-2 instructions of the processor this build is for: [`InstructionLanes`] is the ARM
//! module, the x86-64 one, or a type without values when the build has neither.
//!
//! The features and the target choose the module, and the processor is asked at run time whether it
//! has the instructions ([`available`]). So a program can turn both features on everywhere, and the
//! engine (`engine.rs`) names one type.

#[cfg(all(
    feature = "arm-sha2",
    target_arch = "aarch64",
    target_endian = "little"
))]
pub(crate) use crate::sha256_arm_lanes::ArmSha2Lanes as InstructionLanes;
#[cfg(all(
    feature = "x86-sha-ni",
    not(feature = "x86-avx2"),
    target_arch = "x86_64"
))]
pub(crate) use crate::sha256_x86_lanes::X86ShaNiLanes as InstructionLanes;
#[cfg(all(feature = "x86-avx2", target_arch = "x86_64"))]
pub(crate) use sha_or_avx2::X86Lanes as InstructionLanes;

#[cfg(not(any(
    all(
        feature = "arm-sha2",
        target_arch = "aarch64",
        target_endian = "little"
    ),
    all(feature = "x86-sha-ni", target_arch = "x86_64")
)))]
pub(crate) use absent::NoInstructionLanes as InstructionLanes;

use crate::engine::Sha256EngineName;

/// The instructions, if this processor has them. A build with `--cfg bitcoin2050_shrincs_portable`
/// never uses them: the tests run that way too, so that the portable engine signs and verifies on a
/// processor that has the instructions.
pub(crate) fn available() -> Option<InstructionLanes> {
    if cfg!(bitcoin2050_shrincs_portable) {
        return None;
    }
    InstructionLanes::detected()
}

/// The name of the engine that runs `lanes`.
#[cfg(not(all(feature = "x86-avx2", target_arch = "x86_64")))]
pub(crate) fn name_of(_lanes: InstructionLanes) -> Sha256EngineName {
    InstructionLanes::NAME
}

/// The name of the engine that runs `lanes`.
#[cfg(all(feature = "x86-avx2", target_arch = "x86_64"))]
pub(crate) fn name_of(lanes: InstructionLanes) -> Sha256EngineName {
    lanes.name()
}

/// The SHA instructions of an x86-64 processor, or AVX2 on one that lacks them.
#[cfg(all(feature = "x86-avx2", target_arch = "x86_64"))]
mod sha_or_avx2 {
    use crate::avx2_lanes::Avx2Lanes;
    use crate::engine::{Block, Sha256EngineName};
    use crate::sha256_portable::Sha256State;
    use crate::sha256_x86_lanes::X86ShaNiLanes;
    use crate::whole_work::Work;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum X86Lanes {
        ShaNi(X86ShaNiLanes),
        Avx2(Avx2Lanes),
    }

    impl X86Lanes {
        /// The SHA instructions first: one of them does two rounds.
        pub(crate) fn detected() -> Option<X86Lanes> {
            let sha_ni = X86ShaNiLanes::detected().map(X86Lanes::ShaNi);
            sha_ni.or_else(|| Avx2Lanes::detected().map(X86Lanes::Avx2))
        }

        pub(crate) fn name(self) -> Sha256EngineName {
            match self {
                X86Lanes::ShaNi(_) => X86ShaNiLanes::NAME,
                X86Lanes::Avx2(_) => Avx2Lanes::NAME,
            }
        }

        pub(crate) fn compress_lanes<const LANES: usize>(
            self,
            states: &mut [Sha256State; LANES],
            block_groups: &[[Block; LANES]],
        ) {
            match self {
                X86Lanes::ShaNi(lanes) => lanes.compress_lanes(states, block_groups),
                X86Lanes::Avx2(lanes) => lanes.compress_lanes(states, block_groups),
            }
        }

        pub(crate) fn run_whole(self, start_state: &Sha256State, work: Work<'_>) -> Option<usize> {
            match self {
                X86Lanes::ShaNi(lanes) => lanes.run_whole(start_state, work),
                X86Lanes::Avx2(lanes) => Some(lanes.run_whole(start_state, work)),
            }
        }
    }
}

#[cfg(not(any(
    all(
        feature = "arm-sha2",
        target_arch = "aarch64",
        target_endian = "little"
    ),
    all(feature = "x86-sha-ni", target_arch = "x86_64")
)))]
mod absent {
    use crate::engine::{Block, Sha256EngineName};
    use crate::sha256_portable::Sha256State;
    use crate::whole_work::{Blocks, Work};

    /// The instructions of a target that has none: no value of this type exists, and its methods
    /// cannot run.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum NoInstructionLanes {}

    impl NoInstructionLanes {
        pub(crate) const NAME: Sha256EngineName = Sha256EngineName::Portable;

        pub(crate) fn detected() -> Option<NoInstructionLanes> {
            None
        }

        pub(crate) fn compress_lanes<const LANES: usize>(
            self,
            _states: &mut [Sha256State; LANES],
            _block_groups: &[[Block; LANES]],
        ) {
            match self {}
        }

        pub(crate) fn run_whole(self, _start_state: &Sha256State, work: Work<'_>) -> Option<usize> {
            // What an engine would read of the blocks.
            let Work::Blocks(Blocks {
                blocks: _blocks,
                outputs: _outputs,
            }) = work;
            match self {}
        }
    }
}

/// Which of the two families of x86-64 the crate takes.
#[cfg(all(test, feature = "x86-avx2", target_arch = "x86_64"))]
mod tests {
    use super::{InstructionLanes, available, name_of};
    use crate::avx2_lanes::Avx2Lanes;
    use crate::engine::{Sha256Engine, Sha256EngineName};
    use crate::sha256_x86_lanes::X86ShaNiLanes;

    /// The SHA instructions wherever they are, AVX2 where it is alone, neither elsewhere.
    #[test]
    fn derived_avx2_is_taken_only_without_the_sha_instructions() {
        let has_sha = is_x86_feature_detected!("sha") && is_x86_feature_detected!("sse4.1");
        let has_avx2 = is_x86_feature_detected!("avx2");
        let expected = match (has_sha, has_avx2) {
            (true, _) => Some(Sha256EngineName::X86ShaNiLanes),
            (false, true) => Some(Sha256EngineName::X86Avx2Lanes),
            (false, false) => None,
        };
        assert_eq!(InstructionLanes::detected().map(name_of), expected);
    }

    /// The build that asks for the plain engine alone gets it, whatever the processor has.
    #[test]
    fn neutral_the_portable_build_takes_neither() {
        if cfg!(bitcoin2050_shrincs_portable) {
            assert_eq!(available(), None);
            assert_eq!(Sha256Engine::fastest(), Sha256Engine::portable());
        } else {
            assert_eq!(available(), InstructionLanes::detected());
        }
    }

    /// Each family has its own name, so that a report says which one ran.
    #[test]
    fn breaking_the_two_families_are_never_taken_for_each_other() {
        if let Some(lanes) = X86ShaNiLanes::detected() {
            assert_eq!(
                name_of(InstructionLanes::ShaNi(lanes)).to_string(),
                "x86-sha-ni-lanes"
            );
        }
        if let Some(lanes) = Avx2Lanes::detected() {
            assert_eq!(
                name_of(InstructionLanes::Avx2(lanes)).to_string(),
                "x86-avx2-lanes"
            );
        }
    }
}

/// How the earlier form of the engine, which the tests keep, hashes its lanes. It knew the ARM engine alone.
#[cfg(all(
    test,
    feature = "arm-sha2",
    target_arch = "aarch64",
    target_endian = "little"
))]
impl InstructionLanes {
    /// For every lane `i`, the first 16 bytes of the state that compressing `blocks[i]` into `start_state` gives.
    pub(crate) fn hash_lanes_from_state<const LANES: usize>(
        self,
        start_state: &crate::sha256_portable::Sha256State,
        blocks: &[crate::engine::Block; LANES],
        outputs: &mut [crate::engine::HashValue; LANES],
    ) {
        let mut states = [*start_state; LANES];
        self.compress_lanes(&mut states, std::slice::from_ref(blocks));
        for (output, state) in outputs.iter_mut().zip(&states) {
            *output = crate::engine::truncated_digest(state);
        }
    }
}
