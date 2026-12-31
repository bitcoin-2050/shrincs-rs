// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The example `stateful_signer`, and the file store that it uses: a counter is never used twice. The store
//! writes the next counter durably before any signature, a crash at any point loses at most one leaf, and
//! each refusal names its cause.
//!
//! The crash cases need a process that dies for real. This test is a program of its own
//! (`harness = false`): it runs its tests, and starts itself again as the child that aborts. It reads the
//! options of `cargo test` that choose or list tests, and refuses those that it does not know.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "a test program: a failure is the test failure, with its location"
)]

#[path = "../examples/stateful_signer/signer.rs"]
mod signer;
#[path = "../examples/stateful_signer/store.rs"]
mod store;
#[path = "support/this_program.rs"]
mod this_program;

use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode};
use std::sync::Barrier;
use std::thread;

use bitcoin2050_shrincs::{
    FxmssStructure, SecretKey, SignError, StateError, generate_keys, sign_stateful, verify,
};
use signer::sign_one;
#[cfg(unix)]
use store::entry_at;
use store::{DiskStep, FileStateStore, StoreError, store_new_secret};
use this_program::{started_by, this_program_again};

/// The tree of these tests: unbalanced, depth 4, five stateful signatures.
const STRUCTURE: [u8; 2] = [0, 4];
const BUDGET: u64 = 5;
/// The first argument that makes this program the child of a crash test.
const CHILD_COMMAND: &str = "crash-child";
/// What the child answers when the store refuses to open, the lock taken by another one included.
const RECORD_NOT_OPENED: u8 = 3;
/// Write the state, then sign: the only order that a power cut forgives.
const STEPS_OF_A_RESERVATION: [DiskStep; 5] = [
    DiskStep::Write,
    DiskStep::FlushRecord,
    DiskStep::Rename,
    DiskStep::FlushDirectory,
    DiskStep::GiveReservation,
];

/// A fresh directory for one test, under the target directory.
fn test_directory(test_name: &str) -> PathBuf {
    let directory = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("bitcoin2050-shrincs-state")
        .join(test_name);
    if directory.exists() {
        std::fs::remove_dir_all(&directory).unwrap();
    }
    std::fs::create_dir_all(&directory).unwrap();
    directory
}

fn key(seed_byte: u8) -> SecretKey {
    generate_keys(
        &[seed_byte; 48],
        FxmssStructure::from_bytes(STRUCTURE).unwrap(),
    )
}

fn passing_reservations_advance_and_each_signs_once() {
    let record = test_directory("advance").join("state");
    let secret_key = key(1);
    let mut store = FileStateStore::create(&record, &secret_key).unwrap();
    let public_key = secret_key.public_key().to_bytes();
    let mut leaves = BTreeSet::new();
    for expected_counter in 0..BUDGET {
        let reservation = store.reserve(&secret_key).unwrap();
        assert_eq!(reservation.counter(), expected_counter);
        let signature = sign_stateful(b"message", b"", &secret_key, reservation).unwrap();
        verify(b"message", signature.as_bytes(), b"", &public_key).unwrap();
        leaves.insert((signature.as_bytes()[0], signature.as_bytes()[17]));
    }
    assert_eq!(
        leaves.len(),
        usize::try_from(BUDGET).unwrap(),
        "every signature used its own leaf"
    );
}

fn breaking_spent_budget_is_refused_by_the_store() {
    let record = test_directory("exhausted").join("state");
    let secret_key = key(2);
    let mut store = FileStateStore::create(&record, &secret_key).unwrap();
    for _ in 0..BUDGET {
        store.reserve(&secret_key).unwrap();
    }
    assert_eq!(
        store.reserve(&secret_key),
        Err(StoreError::Record(StateError::Exhausted { budget: BUDGET }))
    );
    assert_eq!(
        store.read_next_counter(&secret_key),
        Ok(BUDGET),
        "a refusal writes nothing"
    );
}

fn breaking_second_store_on_a_held_record_is_refused() {
    let record = test_directory("locked").join("state");
    let secret_key = key(3);
    let held = FileStateStore::create(&record, &secret_key).unwrap();
    assert_eq!(
        FileStateStore::open(&record, &secret_key).unwrap_err(),
        StoreError::Locked
    );
    drop(held);
}

fn breaking_existing_record_is_never_created_again() {
    let record = test_directory("recreate").join("state");
    let secret_key = key(4);
    drop(FileStateStore::create(&record, &secret_key).unwrap());
    assert_eq!(
        FileStateStore::create(&record, &secret_key).unwrap_err(),
        StoreError::RecordExists { path: record }
    );
}

/// A link whose file is away, on a disk not mounted for instance, is not a free place: a new record there
/// would start again at the first leaf.
#[cfg(unix)]
fn breaking_a_record_behind_a_broken_link_is_never_made_again() {
    let directory = test_directory("broken-link");
    let record = directory.join("state");
    std::os::unix::fs::symlink(directory.join("away"), &record).unwrap();
    assert_eq!(
        FileStateStore::create(&record, &key(16)).unwrap_err(),
        StoreError::RecordExists {
            path: record.clone()
        }
    );
    assert!(record.is_symlink(), "the link was replaced");
}

/// The same for the key: a signer that found none would make another key, and another record.
#[cfg(unix)]
fn breaking_a_key_behind_a_broken_link_is_not_an_absent_key() {
    let directory = test_directory("broken-key-link");
    let key_path = directory.join("secret_key");
    std::os::unix::fs::symlink(directory.join("away"), &key_path).unwrap();
    assert!(entry_at(&key_path).unwrap().is_some());
    assert!(entry_at(&directory.join("nothing")).unwrap().is_none());
}

/// Two links to one record would each have their lock, and the first leaf reserved through one of them
/// would put a file in its place: the other one would give that leaf again.
#[cfg(unix)]
fn breaking_a_record_that_is_a_link_is_not_opened() {
    let directory = test_directory("link");
    let record = directory.join("state");
    let secret_key = key(17);
    drop(FileStateStore::create(&record, &secret_key).unwrap());
    let link = directory.join("link-to-the-state");
    std::os::unix::fs::symlink(&record, &link).unwrap();
    assert_eq!(
        FileStateStore::open(&link, &secret_key).unwrap_err(),
        StoreError::RecordIsALink { path: link }
    );
}

/// The same with a hard link, as `ln` gives, or a copy of the folder that keeps its links: neither name gives a leaf
/// while there are two of them, and the one that is left goes on with the next leaf.
fn breaking_a_record_with_two_names_is_not_opened() {
    let directory = test_directory("two-names");
    let record = directory.join("state");
    let second_name = directory.join("second-name-of-the-state");
    let secret_key = key(19);
    let mut store = FileStateStore::create(&record, &secret_key).unwrap();
    assert_eq!(store.reserve(&secret_key).unwrap().counter(), 0);
    drop(store);
    std::fs::hard_link(&record, &second_name).unwrap();
    for path in [&record, &second_name] {
        assert_eq!(
            FileStateStore::open(path, &secret_key).unwrap_err(),
            StoreError::RecordIsALink { path: path.clone() }
        );
    }
    std::fs::remove_file(&second_name).unwrap();
    let mut alone_again = FileStateStore::open(&record, &secret_key).unwrap();
    assert_eq!(alone_again.reserve(&secret_key).unwrap().counter(), 1);
}

/// The disk is full, or it fails, at each step in turn: the caller gets no leaf, since the record on the disk may still
/// offer it. The next reservation gets one that never signed.
fn breaking_a_step_that_the_disk_refuses_gives_no_leaf() {
    let record = test_directory("refused-step").join("state");
    let secret_key = key(20);
    let mut store = FileStateStore::create(&record, &secret_key).unwrap();
    for refused_step in STEPS_OF_A_RESERVATION {
        let counter_before = store.read_next_counter(&secret_key).unwrap();
        let refused = store.reserve_step_by_step(&secret_key, &mut |step| {
            if step == refused_step {
                return Err(io::ErrorKind::StorageFull.into());
            }
            Ok(())
        });
        assert!(
            matches!(
                refused,
                Err(StoreError::Storage {
                    kind: io::ErrorKind::StorageFull,
                    ..
                })
            ),
            "{refused_step:?}: {refused:?}"
        );
        let counter_after = store.read_next_counter(&secret_key).unwrap();
        let has_its_name = matches!(
            refused_step,
            DiskStep::FlushDirectory | DiskStep::GiveReservation
        );
        assert_eq!(
            counter_after,
            counter_before + u64::from(has_its_name),
            "{refused_step:?}"
        );
    }
}

/// The key of the example, whose state is gone: it signs nothing, and gets no other state, which would start again at
/// the first leaf.
fn breaking_the_example_without_its_state_signs_nothing() {
    let folder = test_directory("example-without-its-state");
    sign_one(&folder, b"first").unwrap();
    let record = folder.join("state");
    std::fs::remove_file(&record).unwrap();
    let refused = sign_one(&folder, b"second").unwrap_err();
    assert_eq!(
        refused.to_string(),
        StoreError::RecordMissing {
            path: record.clone()
        }
        .to_string()
    );
    assert!(!record.exists(), "a second state was made for the same key");
}

fn breaking_a_secret_never_takes_the_place_of_a_file() {
    let path = test_directory("secret-twice").join("secret_key");
    store_new_secret(&path, b"first").unwrap();
    let refused = store_new_secret(&path, b"second").unwrap_err();
    assert!(
        matches!(
            refused,
            StoreError::Storage {
                kind: io::ErrorKind::AlreadyExists,
                ..
            }
        ),
        "{refused:?}"
    );
    assert_eq!(std::fs::read(&path).unwrap(), b"first");
}

/// Each run of the example takes the next leaf, and its signature is good for the same key.
fn passing_each_run_of_the_example_takes_the_next_leaf() {
    let folder = test_directory("example");
    let first = sign_one(&folder, b"the same message").unwrap();
    let second = sign_one(&folder, b"the same message").unwrap();
    assert_eq!([first.leaf_number, second.leaf_number], [0, 1]);
    assert_eq!(first.public_key, second.public_key);
    for signed in [first, second] {
        let signature = signed.signature.as_bytes();
        verify(b"the same message", signature, b"", &signed.public_key).unwrap();
    }
}

/// The key, its state, and what goes with it: their owner reads them, and nobody else.
#[cfg(unix)]
fn derived_the_files_of_the_example_are_for_their_owner_alone() {
    use std::os::unix::fs::PermissionsExt as _;
    let folder = test_directory("example-rights");
    sign_one(&folder, b"message").unwrap();
    let mut names = Vec::new();
    for entry in std::fs::read_dir(&folder).unwrap() {
        let file = entry.unwrap();
        let mode = file.metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{}", file.path().display());
        names.push(file.file_name().into_string().unwrap());
    }
    names.sort_unstable();
    assert_eq!(names, ["secret_key", "state", "state.lock"]);
}

/// The order of what reaches the disk. A crash test does not see a flush that is missing: the system still has the bytes
/// of a program that died, and loses them only with the power.
fn derived_a_record_is_flushed_then_named_then_its_directory_is_flushed() {
    let record = test_directory("order").join("state");
    let secret_key = key(21);
    let mut store = FileStateStore::create(&record, &secret_key).unwrap();
    let mut steps = Vec::new();
    store
        .reserve_step_by_step(&secret_key, &mut |step| {
            steps.push(step);
            Ok(())
        })
        .unwrap();
    assert_eq!(steps, STEPS_OF_A_RESERVATION);
}

fn breaking_a_missing_record_is_not_opened() {
    let record = test_directory("missing").join("state");
    assert_eq!(
        FileStateStore::open(&record, &key(18)).unwrap_err(),
        StoreError::RecordMissing {
            path: record.clone()
        }
    );
    assert!(
        !record.exists(),
        "a record was made for a key that may have signed"
    );
}

/// A lock belongs to the open file, which a child process shares for an instant between its
/// creation and its `exec`: a store dropped meanwhile must still release its record.
fn neutral_a_lock_handle_still_open_elsewhere_does_not_keep_the_record_locked() {
    let record = test_directory("lock-shared").join("state");
    let secret_key = key(14);
    let store = FileStateStore::create(&record, &secret_key).unwrap();
    let handle_held_elsewhere = store.duplicate_lock_handle().unwrap();
    drop(store);
    let reopened = FileStateStore::open(&record, &secret_key);
    drop(handle_held_elsewhere);
    assert!(reopened.is_ok(), "the record stayed locked: {reopened:?}");
}

fn breaking_damaged_record_is_refused() {
    let record = test_directory("corrupt").join("state");
    let secret_key = key(5);
    drop(FileStateStore::create(&record, &secret_key).unwrap());
    let mut bytes = std::fs::read(&record).unwrap();
    bytes[60] ^= 1;
    std::fs::write(&record, &bytes).unwrap();
    assert_eq!(
        FileStateStore::open(&record, &secret_key).unwrap_err(),
        StoreError::Record(StateError::Corrupt)
    );
    std::fs::write(&record, &bytes[..10]).unwrap();
    assert_eq!(
        FileStateStore::open(&record, &secret_key).unwrap_err(),
        StoreError::WrongLength
    );
}

fn breaking_record_or_reservation_of_another_key_is_refused() {
    let record = test_directory("another-key").join("state");
    let owner = key(6);
    let stranger = key(7);
    let mut store = FileStateStore::create(&record, &owner).unwrap();
    let reservation = store.reserve(&owner).unwrap();
    let refused = sign_stateful(b"message", b"", &stranger, reservation);
    assert_eq!(refused.unwrap_err(), SignError::ReservationForAnotherKey);
    drop(store);
    assert_eq!(
        FileStateStore::open(&record, &stranger).unwrap_err(),
        StoreError::Record(StateError::AnotherKey)
    );
}

/// Opening and reading change nothing: the counter moves only when reserving.
fn neutral_reopening_and_reading_do_not_advance_the_counter() {
    let record = test_directory("reopen").join("state");
    let secret_key = key(8);
    let mut store = FileStateStore::create(&record, &secret_key).unwrap();
    store.reserve(&secret_key).unwrap();
    drop(store);
    for _ in 0..3 {
        let reopened = FileStateStore::open(&record, &secret_key).unwrap();
        assert_eq!(reopened.read_next_counter(&secret_key), Ok(1));
    }
}

/// What a reservation wrote is what a new store reads: the counter outlives the store.
fn inverse_reserved_counter_is_read_back_after_reopening() {
    let record = test_directory("persisted").join("state");
    let secret_key = key(9);
    let mut store = FileStateStore::create(&record, &secret_key).unwrap();
    let first = store.reserve(&secret_key).unwrap().counter();
    drop(store);
    let mut reopened = FileStateStore::open(&record, &secret_key).unwrap();
    assert_eq!(reopened.reserve(&secret_key).unwrap().counter(), first + 1);
}

/// This program as a child, ready to start in `directory`.
fn child_in(
    directory: &Path,
    record: &Path,
    seed_byte: u8,
    crash_point: &str,
    message_number: usize,
) -> Command {
    let mut child = this_program_again();
    child
        .current_dir(directory)
        .arg(CHILD_COMMAND)
        .arg(record)
        .arg(seed_byte.to_string())
        .arg(crash_point)
        .arg(message_number.to_string());
    child
}

/// Runs this program once as a child; returns whether it exited normally.
fn run_child(record: &Path, seed_byte: u8, crash_point: &str, message_number: usize) -> bool {
    let directory = record.parent().unwrap();
    let mut child = child_in(directory, record, seed_byte, crash_point, message_number);
    child.status().unwrap().success()
}

/// The signatures the children left beside the record: counter, message number and bytes.
fn signatures_left(directory: &Path) -> Vec<(u64, String, Vec<u8>)> {
    let mut signatures = Vec::new();
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        let Some(rest) = name.strip_prefix("state.signature-") else {
            continue;
        };
        let (counter, message_number) = rest.split_once('-').unwrap();
        signatures.push((
            counter.parse().unwrap(),
            message_number.to_owned(),
            std::fs::read(&path).unwrap(),
        ));
    }
    signatures
}

/// A record given by its name alone is in the current directory: it is stored there, and each run signs
/// with the next leaf.
fn passing_a_record_without_a_directory_is_in_the_current_one() {
    let directory = test_directory("bare-name");
    let record = Path::new("state");
    for message_number in 0..2 {
        let mut child = child_in(&directory, record, 0x0d, "none", message_number);
        assert!(
            child.status().unwrap().success(),
            "run {message_number} signed nothing"
        );
    }
    let counters: BTreeSet<u64> = signatures_left(&directory)
        .iter()
        .map(|signature| signature.0)
        .collect();
    assert_eq!(counters, BTreeSet::from([0, 1]));
}

/// Opens the record as soon as the other signers leave it.
fn open_when_free(record: &Path, secret_key: &SecretKey) -> FileStateStore {
    loop {
        match FileStateStore::open(record, secret_key) {
            Ok(store) => return store,
            Err(StoreError::Locked) => thread::yield_now(),
            Err(error) => panic!("the record cannot be opened: {error}"),
        }
    }
}

/// Threads of one program that open the same record at the same moment: the lock belongs to each open
/// file, so it stops them as it stops other programs, and no counter comes out twice.
fn passing_threads_of_one_program_never_take_the_same_leaf() {
    const THREADS: usize = 8;
    const LEAVES_PER_THREAD: usize = 4;
    let record = test_directory("threads").join("state");
    let depth = u8::try_from(THREADS * LEAVES_PER_THREAD - 1).unwrap();
    let structure = FxmssStructure::from_bytes([0, depth]).unwrap();
    let secret_key = generate_keys(&[0x0e; 48], structure);
    drop(FileStateStore::create(&record, &secret_key).unwrap());
    let start = Barrier::new(THREADS);
    let take_leaves = || -> Vec<u64> {
        start.wait();
        let mut counters = Vec::new();
        for _ in 0..LEAVES_PER_THREAD {
            let mut store = open_when_free(&record, &secret_key);
            counters.push(store.reserve(&secret_key).unwrap().counter());
        }
        counters
    };
    let counters: Vec<u64> = thread::scope(|scope| {
        let signers: Vec<_> = (0..THREADS).map(|_| scope.spawn(take_leaves)).collect();
        signers
            .into_iter()
            .flat_map(|signer| signer.join().unwrap())
            .collect()
    });
    let distinct: BTreeSet<u64> = counters.iter().copied().collect();
    assert_eq!(counters.len(), THREADS * LEAVES_PER_THREAD);
    assert_eq!(distinct.len(), counters.len(), "a counter came out twice");
}

/// Programs started together on the same record: those that find it locked try again, and each signature
/// has a leaf of its own.
fn passing_programs_started_together_never_take_the_same_leaf() {
    let directory = test_directory("programs");
    let record = directory.join("state");
    drop(FileStateStore::create(&record, &key(0x0f)).unwrap());
    let programs = usize::try_from(BUDGET).unwrap();
    let mut waiting: Vec<usize> = (0..programs).collect();
    while !waiting.is_empty() {
        let started: Vec<(usize, Child)> = waiting
            .iter()
            .map(|&number| {
                let mut child = child_in(&directory, &record, 0x0f, "none", number);
                (number, child.spawn().unwrap())
            })
            .collect();
        waiting.clear();
        for (number, mut child) in started {
            match child.wait().unwrap().code() {
                Some(0) => {}
                Some(code) if code == i32::from(RECORD_NOT_OPENED) => waiting.push(number),
                code => panic!("program {number} ended with {code:?}"),
            }
        }
    }
    let signatures = signatures_left(&directory);
    let counters: BTreeSet<u64> = signatures.iter().map(|signature| signature.0).collect();
    assert_eq!(signatures.len(), programs);
    assert_eq!(counters.len(), programs, "a counter signed twice");
}

/// A process killed after the durable write and before signing loses its counter: the next one
/// signs with the next counter.
fn derived_crash_after_the_write_and_before_signing_loses_one_leaf_never_reuses_it() {
    let directory = test_directory("crash-after-rename");
    let record = directory.join("state");
    assert!(!run_child(&record, 0x0a, "after-rename", 0));
    assert!(
        signatures_left(&directory).is_empty(),
        "the child died before signing"
    );
    assert!(run_child(&record, 0x0a, "none", 1));
    let counters: Vec<u64> = signatures_left(&directory)
        .iter()
        .map(|signature| signature.0)
        .collect();
    assert_eq!(counters, [1]);
}

/// A process killed after writing the temporary file and before the rename leaves the record as it
/// was, and no signature: the counter it would have used is still unused, and the next process uses
/// it once.
fn derived_crash_before_the_rename_leaves_the_record_and_no_signature() {
    let directory = test_directory("crash-before-rename");
    let record = directory.join("state");
    assert!(run_child(&record, 0x0b, "none", 0));
    assert!(!run_child(&record, 0x0b, "before-rename", 1));
    assert!(
        record.with_extension("tmp").exists(),
        "the child died after writing the temporary file"
    );
    let secret_key = key(0x0b);
    assert_eq!(
        FileStateStore::open(&record, &secret_key)
            .unwrap()
            .read_next_counter(&secret_key),
        Ok(1)
    );
    assert!(run_child(&record, 0x0b, "none", 2));
    let mut counters: Vec<u64> = signatures_left(&directory)
        .iter()
        .map(|signature| signature.0)
        .collect();
    counters.sort_unstable();
    assert_eq!(counters, [0, 1]);
}

/// Crashes at every point, again and again, past the budget: every signature made verifies, no
/// counter signs twice, and the record always holds a counter above every signature made.
fn derived_repeated_crashes_never_reuse_a_counter() {
    let directory = test_directory("crash-campaign");
    let record = directory.join("state");
    let crash_points = [
        "after-signing",
        "before-rename",
        "after-rename",
        "none",
        "after-signing",
    ];
    for (message_number, crash_point) in crash_points.iter().cycle().take(12).enumerate() {
        run_child(&record, 0x0c, crash_point, message_number);
    }
    let secret_key = key(0x0c);
    let next_counter = FileStateStore::open(&record, &secret_key)
        .unwrap()
        .read_next_counter(&secret_key)
        .unwrap();
    let signatures = signatures_left(&directory);
    let counters: BTreeSet<u64> = signatures.iter().map(|signature| signature.0).collect();
    assert_eq!(counters.len(), signatures.len(), "a counter signed twice");
    assert!(counters.iter().all(|counter| *counter < next_counter));
    let public_key = secret_key.public_key().to_bytes();
    for (counter, message_number, signature) in &signatures {
        let verdict = verify(message_number.as_bytes(), signature, b"", &public_key);
        assert!(verdict.is_ok(), "counter {counter}: {verdict:?}");
    }
}

/// The child: opens or creates the record, reserves, signs, writes the signature beside the record,
/// and aborts at the point it is told: `before-rename`, `after-rename`, `after-signing` or `none`.
fn crash_child(arguments: &[String]) -> ExitCode {
    let [record, seed_byte, crash_point, message_number] = arguments else {
        return ExitCode::from(2);
    };
    let secret_key = key(seed_byte.parse().expect("the seed byte is a number"));
    let record_path = PathBuf::from(record);
    let opened = if record_path.exists() {
        FileStateStore::open(&record_path, &secret_key)
    } else {
        FileStateStore::create(&record_path, &secret_key)
    };
    let Ok(mut store) = opened else {
        return ExitCode::from(RECORD_NOT_OPENED);
    };
    let mut stop_at_the_crash_point = |step: DiskStep| {
        let stops = match step {
            DiskStep::Rename => crash_point == "before-rename",
            DiskStep::GiveReservation => crash_point == "after-rename",
            DiskStep::Write | DiskStep::FlushRecord | DiskStep::FlushDirectory => false,
        };
        if stops {
            std::process::abort();
        }
        Ok(())
    };
    let Ok(reservation) = store.reserve_step_by_step(&secret_key, &mut stop_at_the_crash_point)
    else {
        return ExitCode::from(4);
    };
    let counter = reservation.counter();
    let Ok(signature) = sign_stateful(message_number.as_bytes(), b"", &secret_key, reservation)
    else {
        return ExitCode::from(5);
    };
    let signature_path =
        record_path.with_extension(format!("signature-{counter}-{message_number}"));
    if std::fs::write(signature_path, signature.as_bytes()).is_err() {
        return ExitCode::from(6);
    }
    if crash_point == "after-signing" {
        std::process::abort();
    }
    ExitCode::SUCCESS
}

/// A test and its name, for the table below.
type NamedTest = (&'static str, fn());

macro_rules! test {
    ($function:ident) => {
        (stringify!($function), $function as fn())
    };
}

const TESTS: &[NamedTest] = &[
    test!(passing_reservations_advance_and_each_signs_once),
    test!(passing_a_record_without_a_directory_is_in_the_current_one),
    test!(passing_threads_of_one_program_never_take_the_same_leaf),
    test!(passing_programs_started_together_never_take_the_same_leaf),
    test!(passing_each_run_of_the_example_takes_the_next_leaf),
    test!(breaking_spent_budget_is_refused_by_the_store),
    test!(breaking_second_store_on_a_held_record_is_refused),
    test!(breaking_existing_record_is_never_created_again),
    #[cfg(unix)]
    test!(breaking_a_record_behind_a_broken_link_is_never_made_again),
    #[cfg(unix)]
    test!(breaking_a_key_behind_a_broken_link_is_not_an_absent_key),
    #[cfg(unix)]
    test!(breaking_a_record_that_is_a_link_is_not_opened),
    test!(breaking_a_record_with_two_names_is_not_opened),
    test!(breaking_a_step_that_the_disk_refuses_gives_no_leaf),
    test!(breaking_the_example_without_its_state_signs_nothing),
    test!(breaking_a_secret_never_takes_the_place_of_a_file),
    test!(breaking_a_missing_record_is_not_opened),
    test!(breaking_damaged_record_is_refused),
    test!(breaking_record_or_reservation_of_another_key_is_refused),
    test!(breaking_an_option_that_is_not_known_runs_nothing),
    test!(neutral_a_test_left_out_leaves_all_the_others),
    test!(derived_a_program_starts_again_by_the_emulator_that_runs_it),
    test!(neutral_a_lock_handle_still_open_elsewhere_does_not_keep_the_record_locked),
    test!(neutral_reopening_and_reading_do_not_advance_the_counter),
    test!(inverse_reserved_counter_is_read_back_after_reopening),
    test!(derived_crash_after_the_write_and_before_signing_loses_one_leaf_never_reuses_it),
    test!(derived_crash_before_the_rename_leaves_the_record_and_no_signature),
    test!(derived_repeated_crashes_never_reuse_a_counter),
    test!(derived_a_record_is_flushed_then_named_then_its_directory_is_flushed),
    #[cfg(unix)]
    test!(derived_the_files_of_the_example_are_for_their_owner_alone),
];

/// What `cargo test` asks for. The names of the options are those of its default harness.
#[derive(Debug, Default, PartialEq, Eq)]
struct Request {
    /// Parts of the names of the tests to run: all of them when there is none.
    filters: Vec<String>,
    /// Parts of the names of the tests to leave out.
    skipped: Vec<String>,
    /// Whether the names must be the whole ones.
    is_exact: bool,
    /// Whether the names are printed and nothing runs.
    is_list: bool,
    /// Whether the tests marked `ignore` alone are wanted: there is none here.
    is_ignored_alone: bool,
}

impl Request {
    /// Reads the arguments. An option that is not known here is an error: to run the tests without it would say that
    /// something was done that was not.
    fn read(arguments: &[String]) -> Result<Request, String> {
        let mut request = Request::default();
        let mut words = arguments.iter();
        while let Some(word) = words.next() {
            let (option, value) = match word.split_once('=') {
                Some((option, value)) if word.starts_with("--") => (option, Some(value.to_owned())),
                _ => (word.as_str(), None),
            };
            match option {
                "--skip" => {
                    let name = value.or_else(|| words.next().cloned());
                    request
                        .skipped
                        .push(name.ok_or("--skip needs the name of a test")?);
                }
                "--exact" => request.is_exact = true,
                "--list" => request.is_list = true,
                "--ignored" => request.is_ignored_alone = true,
                // How the tests are shown, or how many run at once: here they run one after the other, and show all.
                "--nocapture" | "--no-capture" | "--show-output" | "--quiet" | "-q"
                | "--include-ignored" => {}
                "--test-threads" | "--color" | "--format" => {
                    if value.or_else(|| words.next().cloned()).is_none() {
                        return Err(format!("{option} needs a value"));
                    }
                }
                _ if word.starts_with('-') => {
                    return Err(format!("this test program does not know the option {word}"));
                }
                _ => request.filters.push(word.clone()),
            }
        }
        Ok(request)
    }

    fn wants(&self, name: &str) -> bool {
        let is_named_in = |parts: &[String]| {
            parts.iter().any(|part| {
                if self.is_exact {
                    name == part
                } else {
                    name.contains(part.as_str())
                }
            })
        };
        let is_chosen = self.filters.is_empty() || is_named_in(&self.filters);
        is_chosen && !is_named_in(&self.skipped) && !self.is_ignored_alone
    }

    /// Whether some tests were left out on purpose: nothing else explains that none has run.
    fn leaves_tests_out(&self) -> bool {
        !self.filters.is_empty() || !self.skipped.is_empty() || self.is_ignored_alone
    }
}

/// Runs the tests that are wanted, and says how many, as the default harness does.
fn run_tests(request: &Request) -> ExitCode {
    let mut passed = 0;
    let mut failed = 0;
    for (name, test) in TESTS.iter().filter(|(name, _)| request.wants(name)) {
        let is_passed = std::panic::catch_unwind(test).is_ok();
        println!(
            "test {name} ... {}",
            if is_passed { "ok" } else { "FAILED" }
        );
        passed += usize::from(is_passed);
        failed += usize::from(!is_passed);
    }
    let left_out = TESTS.len() - passed - failed;
    let has_run_nothing = passed + failed == 0 && !request.leaves_tests_out();
    let is_success = failed == 0 && !has_run_nothing;
    println!(
        "\ntest result: {}. {passed} passed; {failed} failed; 0 ignored; 0 measured; {left_out} filtered out\n",
        if is_success { "ok" } else { "FAILED" }
    );
    if is_success {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// `--skip` leaves out what it names, and nothing else: its value was once taken for the name of the only tests to run,
/// and none ran.
fn neutral_a_test_left_out_leaves_all_the_others() {
    let words = |line: &str| -> Vec<String> { line.split(' ').map(str::to_owned).collect() };
    let count_wanted = |line: &str| {
        let request = Request::read(&words(line)).unwrap();
        TESTS.iter().filter(|(name, _)| request.wants(name)).count()
    };
    let every_test = TESTS.len();
    assert_eq!(count_wanted("--nocapture"), every_test);
    assert_eq!(count_wanted("--skip a_name_that_no_test_has"), every_test);
    let one = "breaking_a_missing_record_is_not_opened";
    assert_eq!(count_wanted(&format!("--skip {one}")), every_test - 1);
    assert_eq!(
        count_wanted(&format!("--skip={one} --test-threads 1")),
        every_test - 1
    );
    assert_eq!(count_wanted(&format!("{one} --exact")), 1);
    assert_eq!(count_wanted("a_missing_record --exact"), 0);
    assert_eq!(count_wanted("--ignored"), 0);
}

fn breaking_an_option_that_is_not_known_runs_nothing() {
    let answer = |word: &str| this_program_again().arg(word).output().unwrap();
    let unknown = answer("--shuffle");
    assert!(!unknown.status.success());
    assert!(unknown.stdout.is_empty(), "a test has run");
    let text = String::from_utf8(unknown.stderr).unwrap();
    assert!(
        text.contains("does not know the option --shuffle"),
        "{text}"
    );
    assert!(!answer("--skip").status.success());
}

/// On an imitated processor, the emulator starts the other process too. On a real one, nothing comes before the program.
fn derived_a_program_starts_again_by_the_emulator_that_runs_it() {
    let words_of = |emulator: &str| -> Vec<String> {
        let command = started_by(emulator, Path::new("the-tests"));
        std::iter::once(command.get_program())
            .chain(command.get_args())
            .map(|word| word.to_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(
        words_of("qemu-x86_64 -cpu max -L /usr/x86_64-linux-gnu"),
        [
            "qemu-x86_64",
            "-cpu",
            "max",
            "-L",
            "/usr/x86_64-linux-gnu",
            "the-tests"
        ]
    );
    assert_eq!(words_of(""), ["the-tests"]);
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if arguments.first().map(String::as_str) == Some(CHILD_COMMAND) {
        return crash_child(&arguments[1..]);
    }
    let request = match Request::read(&arguments) {
        Ok(request) => request,
        Err(refusal) => {
            eprintln!("{refusal}");
            return ExitCode::FAILURE;
        }
    };
    if request.is_list {
        for (name, _) in TESTS.iter().filter(|(name, _)| request.wants(name)) {
            println!("{name}: test");
        }
        return ExitCode::SUCCESS;
    }
    run_tests(&request)
}
