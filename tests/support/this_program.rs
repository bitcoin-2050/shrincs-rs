// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! A test program that starts itself again, on this processor or on one that an emulator imitates.
//!
//! An emulator runs one program. What that program starts goes to the system, which knows nothing of the emulator: it
//! refuses the program of another processor, or runs it in a way of its own. The other process must be started by the
//! same emulator.

use std::path::Path;
use std::process::Command;

/// The emulator and its options, separated by spaces, as `reproduce/checks.py` gives them. Not there on a real processor.
const EMULATOR_VARIABLE: &str = "BITCOIN2050_SHRINCS_EMULATOR";

/// This program, ready to be started again.
pub(crate) fn this_program_again() -> Command {
    let program = std::env::current_exe().expect("the path of this program");
    let emulator = std::env::var(EMULATOR_VARIABLE).unwrap_or_default();
    started_by(&emulator, &program)
}

/// `program` started by `emulator`, or by itself when there is none.
pub(crate) fn started_by(emulator: &str, program: &Path) -> Command {
    let mut words = emulator.split_whitespace();
    let Some(emulator_program) = words.next() else {
        return Command::new(program);
    };
    let mut command = Command::new(emulator_program);
    command.args(words).arg(program);
    command
}
