// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! A word found in a register, looked for again with two other keys, each in a process of its own.
//!
//! A register may hold a single word of a secret, so four bytes are searched for, and four bytes are found by chance too.
//! There are 469,500 pieces of secrets, and in one run the calls leave 2,500 places with something in them (counted on
//! x86-64): 469,500 x 2,500 / 2^32 = 0.27 finds, a run in four or five. Those places hold addresses, which change with
//! each process, and the end of a signature, that everybody may read: which part of it stays there depends on the address
//! where it was copied.
//!
//! A secret that is left behind follows the key: the same call leaves a word of it with each of the three. Chance has 288
//! places at most after one call on its two engines: it finds a word with another key 3 times in 100, and with both once in
//! 1,000. With the first find, it makes one run in 4,000 red.
//!
//! Eight bytes in a row are no chance, 469,500 x 2,500 / 2^64: they are refused at once, with the first key.

use std::io::Write as _;

use crate::this_program::this_program_again;

/// The two keys that a find is tried with. The process that asks has the key 0.
pub(crate) const OTHER_KEYS: [u8; 2] = [1, 2];
/// Which key the process works with, when another one started it.
const KEY_VARIABLE: &str = "BITCOIN2050_SHRINCS_WIPING_KEY";
/// The name of the call to search after.
const CALL_VARIABLE: &str = "BITCOIN2050_SHRINCS_WIPING_CALL";
/// The test that the other process runs.
const TEST_OF_THE_OTHER_PROCESS: &str =
    "tests::neutral_another_process_searches_after_one_call_when_it_is_asked";
/// How a line that tells of a find starts, in what the other process prints.
const FIND_LINE_START: &str = "FIND ";

/// The key of this process: 0, or the one that the process which started it asks for.
pub(crate) fn key_of_this_process() -> u8 {
    std::env::var(KEY_VARIABLE).map_or(0, |key| key.parse().expect("the number of a key"))
}

/// The call that this process was started for, if it was.
pub(crate) fn call_asked_for() -> Option<String> {
    std::env::var(CALL_VARIABLE).ok()
}

/// Tells the process that started this one of `finds`.
pub(crate) fn tell_the_first_process(finds: &[String]) {
    for find in finds {
        println!("{FIND_LINE_START}{find}");
    }
}

/// What the call named `call_name` leaves in the registers with the key `key`.
pub(crate) fn finds_with_key(key: u8, call_name: &str) -> Vec<String> {
    let output = this_program_again()
        .args(["--exact", TEST_OF_THE_OTHER_PROCESS, "--nocapture"])
        .env(KEY_VARIABLE, key.to_string())
        .env(CALL_VARIABLE, call_name)
        .output()
        .expect("this program starts again");
    let printed = String::from_utf8_lossy(&output.stdout);
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{call_name}: {printed}{errors}");
    assert!(printed.contains("1 passed"), "{call_name}: {printed}");
    printed
        .lines()
        .filter_map(|line| line.split_once(FIND_LINE_START))
        .map(|(_, find)| find.to_owned())
        .collect()
}

/// Keeps the finds of a test that passes in what the run shows: the harness hides what such a test prints.
pub(crate) fn keep_in_the_log(finds: &[String], key_without_any: u8) {
    let mut log = std::io::stderr();
    for find in finds {
        writeln!(log, "by chance, not with key {key_without_any}: {find}")
            .expect("the errors of a run are written somewhere");
    }
}
