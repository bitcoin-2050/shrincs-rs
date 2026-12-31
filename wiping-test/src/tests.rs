// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The tests: each call of the library that touches a secret, on every engine.

use bitcoin2050_shrincs::{
    SecretKey, Sha256Engine, SignError, Signer, StateRecord, TreeShape, generate_keys_with_engine,
    sign_stateful_with_engine, sign_stateless_with_engine, wipe,
};

use crate::given_back::{SECRETS_BYTES, secrets_given_back_by};
use crate::other_keys::{
    OTHER_KEYS, call_asked_for, finds_with_key, keep_in_the_log, tell_the_first_process,
};
#[cfg(feature = "parallel")]
use crate::painted_stack::PAINT_BYTE;
use crate::painted_stack::{LibraryCall, REGISTER_MARK, run_on_painted_stack};
use crate::registers::{
    KEPT_REGISTERS, every_register, leave_in_a_register, note_kept_registers,
    registers_a_function_may_change, registers_after,
};
use crate::search::{HiddenPieces, Piece, search, values_in};
use crate::secrets::secrets_of;
use crate::subject::{BALANCED_TREE, MESSAGE, SMALL_TREE, Subject, seed_of_key};
#[cfg(feature = "parallel")]
use crate::worker_stacks::stacks_of_the_threads_opened_by;

/// The stack that the README asks of a thread that signs.
const PROMISED_STACK_BYTES: usize = 256 * 1024;
/// `STACK_SCRUB_BYTES` of `src/secret.rs`; a test below reads it there.
const LIBRARY_SCRUB_BYTES: usize = 176 * 1024;
/// How the library writes that constant, as the test looks for it.
const LIBRARY_SCRUB_SOURCE_LINE: &str = "pub(crate) const STACK_SCRUB_BYTES: usize = 176 * 1024;";
/// What the library scrubs below the deepest computation, at least: another compiler may make deeper frames.
const SMALLEST_MARGIN_BYTES: usize = 8 * 1024;

/// Whether a function scrubs the stack before it returns: those that compute on a secret do.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Scrubbing {
    LeavesTheStack,
    ScrubsTheStack,
}

fn call_generate_keys(subject: &mut Subject) {
    let secret_key = generate_keys_with_engine(subject.engine, &subject.seed, subject.structure);
    subject.public_key = secret_key.public_key().to_bytes();
}

fn call_sign_stateful(subject: &mut Subject) {
    let reservation = subject
        .reservation
        .take()
        .expect("the subject holds a reservation");
    let signature = sign_stateful_with_engine(
        subject.engine,
        MESSAGE,
        b"",
        &subject.secret_key,
        reservation,
    )
    .expect("the reservation signs");
    subject.signature = signature.as_bytes().to_vec();
}

fn call_sign_stateless(subject: &mut Subject) {
    let signature =
        sign_stateless_with_engine(subject.engine, MESSAGE, b"", &subject.secret_key, None)
            .expect("a short message signs");
    subject.signature = signature.as_bytes().to_vec();
}

/// Both computations have run when this is refused: as much work on the seeds as a signature that is given.
fn call_refused_sign_stateless(subject: &mut Subject) {
    let refusal =
        sign_stateless_with_engine(subject.engine, MESSAGE, b"", &subject.changed_key, None);
    assert_eq!(refusal, Err(SignError::InconsistentSecretKey));
}

/// The signer that this makes is kept: dropping it would run after the call.
fn call_signer_new(subject: &mut Subject) {
    let secret_key = subject.key_to_keep.take().expect("a key to keep");
    let signer = Signer::with_engine(subject.engine, secret_key).expect("the key is right");
    subject.signer = Some(signer);
}

fn call_signer_sign_stateful(subject: &mut Subject) {
    let reservation = subject
        .reservation
        .take()
        .expect("the subject holds a reservation");
    let signer = subject.signer.as_ref().expect("the subject has a signer");
    let signature = signer
        .sign_stateful(MESSAGE, b"", reservation)
        .expect("the reservation signs");
    subject.signature = signature.as_bytes().to_vec();
}

fn call_signer_sign_stateless(subject: &mut Subject) {
    let signer = subject.signer.as_ref().expect("the subject has a signer");
    let signature = signer
        .sign_stateless(MESSAGE, b"", None)
        .expect("a short message signs");
    subject.signature = signature.as_bytes().to_vec();
}

fn call_public_key(subject: &mut Subject) {
    subject.public_key = subject.secret_key.public_key().to_bytes();
}

fn call_state_reserve(subject: &mut Subject) {
    let reservation = subject
        .record
        .reserve(&subject.secret_key)
        .expect("counter 1 is free");
    subject.reservation = Some(reservation);
}

fn call_state_record_create(subject: &mut Subject) {
    subject.record = StateRecord::new_with_engine(subject.engine, &subject.secret_key)
        .expect("the key was made from its seed");
}

/// The key is moved out of its `Result`, as callers do: the move copies the pointer to the seeds,
/// never the seeds.
fn call_read_secret_key(subject: &mut Subject) {
    let secret_key = SecretKey::from_bytes(&subject.secret_key_bytes).expect("the key reads back");
    subject.public_key = secret_key.public_key().to_bytes();
}

fn call_write_secret_key(subject: &mut Subject) {
    subject.secret_key.write_to(&mut subject.secret_key_bytes);
}

/// The caller's own copy: once it is wiped, it is nowhere, the registers it went through included.
fn call_wipe_a_copy(subject: &mut Subject) {
    subject.secret_key_bytes = subject.secret_key.to_bytes();
    wipe(&mut subject.secret_key_bytes);
}

/// Nothing to wipe: the registers are all that is left to clean.
fn call_clean_registers(_subject: &mut Subject) {
    wipe(&mut []);
}

fn call_consistency_check(subject: &mut Subject) {
    subject.is_consistent = subject.secret_key.is_consistent(subject.engine);
}

fn call_consistency_check_with(subject: &mut Subject) {
    let key = &subject.secret_key;
    subject.is_consistent = key.is_consistent_with(subject.structure, subject.engine);
}

/// Copies `sk_seed` into this frame and never wipes it: the search must see it.
fn call_leaving_a_secret_on_purpose(subject: &mut Subject) {
    let mut copy = [0_u8; 16];
    copy.copy_from_slice(&subject.seed[..16]);
    std::hint::black_box(&copy);
}

fn call_nothing(_subject: &mut Subject) {}

fn every_engine() -> Vec<Sha256Engine> {
    let mut engines = vec![Sha256Engine::portable()];
    if Sha256Engine::fastest() != Sha256Engine::portable() {
        engines.push(Sha256Engine::fastest());
    }
    engines
}

/// Leaves the start of `sk_seed` in a register: the search must see it there.
fn call_leaving_a_secret_in_a_register(subject: &mut Subject) {
    let mut copy = [0_u8; 16];
    copy.copy_from_slice(&subject.seed[..16]);
    leave_in_a_register(&copy);
}

/// Leaves one word of `sk_seed` in a register, as a computation on words does.
fn call_leaving_a_word_in_a_register(subject: &mut Subject) {
    let [first, second, third, fourth, ..] = subject.seed;
    leave_a_word_in_a_register([first, second, third, fourth]);
}

/// The first word of the seed of the key 0, written here: read from the seed, the rest of it would go through the
/// registers too.
const FIRST_WORD_OF_KEY_0: [u8; 4] = [0x31, 0x7e, 0xcb, 0x18];

/// Leaves what the key 0 has as a secret, whatever the key is: an address or a public value may look like that.
fn call_leaving_what_looks_like_a_secret(_subject: &mut Subject) {
    leave_a_word_in_a_register(FIRST_WORD_OF_KEY_0);
}

fn leave_a_word_in_a_register(word: [u8; 4]) {
    let mut register = [0; 16];
    register[..4].copy_from_slice(&word);
    leave_in_a_register(&register);
}

/// The calls after which the registers are searched, by the names that the messages give them.
const CALLS_BY_NAME: [(&str, LibraryCall); 18] = [
    ("generate_keys", call_generate_keys),
    ("sign_stateful", call_sign_stateful),
    ("sign_stateless", call_sign_stateless),
    ("sign_stateless, refused", call_refused_sign_stateless),
    ("Signer::new", call_signer_new),
    ("Signer::sign_stateful", call_signer_sign_stateful),
    ("Signer::sign_stateless", call_signer_sign_stateless),
    ("public_key", call_public_key),
    ("StateRecord::new", call_state_record_create),
    ("StateRecord::reserve", call_state_reserve),
    ("SecretKey::from_bytes", call_read_secret_key),
    ("SecretKey::write_to", call_write_secret_key),
    ("wipe", call_wipe_a_copy),
    ("is_consistent", call_consistency_check),
    ("is_consistent_with", call_consistency_check_with),
    ("a careless call", call_leaving_a_secret_in_a_register),
    (
        "a call careless with a word",
        call_leaving_a_word_in_a_register,
    ),
    (
        "a call with an address",
        call_leaving_what_looks_like_a_secret,
    ),
];

fn call_named(call_name: &str) -> LibraryCall {
    let named = CALLS_BY_NAME.iter().find(|(name, _)| *name == call_name);
    named.expect("the call is in the table").1
}

/// What was found in the registers after a call: how many of the finds are eight bytes in a row, how many a
/// single word, and each register that holds one, with its value.
#[derive(Default)]
struct RegisterFinds {
    eight_bytes: usize,
    words: usize,
    shown: Vec<String>,
}

/// Runs one call on every engine, and searches each register.
fn finds_in_the_registers(call_name: &str) -> RegisterFinds {
    let mut finds = RegisterFinds::default();
    for engine in every_engine() {
        let mut subject = Subject::prepare(engine);
        let secrets = secrets_of(&subject.seed, subject.structure);
        let registers = run_on_painted_stack(call_named(call_name), &mut subject).registers;
        let words = HiddenPieces::of_secrets(Piece::OneWord, &secrets, &subject.signature);
        let eight_bytes = HiddenPieces::of_secrets(Piece::EightBytes, &secrets, &subject.signature);
        for (register, place) in every_register() {
            let value = &registers[place];
            let found = words.found_in(value, 0);
            if found.total_pieces() == 0 {
                continue;
            }
            finds.words += found.total_pieces();
            finds.eight_bytes += eight_bytes.found_in(value, 0).total_pieces();
            let names: Vec<&str> = found.pieces_by_secret.into_keys().collect();
            finds.shown.push(format!(
                "{call_name} on {} left {} in {register}: {value:02x?}",
                engine.name(),
                names.join(" and ")
            ));
        }
    }
    finds
}

/// The pieces of secrets that one call left in the registers. A single word counts when the call leaves one with two
/// other keys too: chance finds some with one key (`other_keys.rs`).
fn pieces_in_the_registers(call_name: &str) -> usize {
    let finds = finds_in_the_registers(call_name);
    for find in &finds.shown {
        println!("    {find}");
    }
    if finds.eight_bytes > 0 {
        return finds.eight_bytes;
    }
    if finds.words > 0 {
        for key in OTHER_KEYS {
            let with_this_key = finds_with_key(key, call_name);
            if with_this_key.is_empty() {
                keep_in_the_log(&finds.shown, key);
                return 0;
            }
            for find in with_this_key {
                println!("    with key {key}: {find}");
            }
        }
    }
    finds.words
}

/// The registers that a call may change, and did not.
fn registers_not_changed_by(call: LibraryCall) -> Vec<String> {
    let mut subject = Subject::prepare(Sha256Engine::portable());
    let registers = run_on_painted_stack(call, &mut subject).registers;
    let mark = REGISTER_MARK.to_ne_bytes();
    registers_a_function_may_change()
        .into_iter()
        .filter(|(_, place)| {
            registers[place.clone()]
                .chunks(mark.len())
                .any(|bytes| *bytes == mark)
        })
        .map(|(name, _)| name)
        .collect()
}

/// Runs one call on every engine, with the small tree; returns the pieces of secrets found in all.
fn pieces_left_by(call: LibraryCall, call_name: &str, scrubbing: Scrubbing) -> usize {
    pieces_left_with_tree(SMALL_TREE, call, call_name, scrubbing)
}

/// The calls whose work depends on the tree, on a balanced one, side by side: without optimisation, each of them takes a
/// while. Returns the pieces of secrets that each left.
fn pieces_left_with_a_balanced_tree() -> Vec<(&'static str, usize)> {
    let calls: [(LibraryCall, &str); 7] = [
        (call_generate_keys, "generate_keys"),
        (call_consistency_check_with, "is_consistent_with"),
        (call_state_record_create, "StateRecord::new"),
        (call_sign_stateful, "sign_stateful"),
        (call_signer_new, "Signer::new"),
        (call_signer_sign_stateful, "Signer::sign_stateful"),
        (call_signer_sign_stateless, "Signer::sign_stateless"),
    ];
    std::thread::scope(|scope| {
        calls
            .map(|(call, call_name)| {
                let search = move || {
                    let scrubbing = Scrubbing::ScrubsTheStack;
                    pieces_left_with_tree(BALANCED_TREE, call, call_name, scrubbing)
                };
                (call_name, scope.spawn(search))
            })
            .map(|(call_name, search)| (call_name, search.join().expect("the search ends")))
            .to_vec()
    })
}

/// What a call left on the stacks of the threads that the library opened for it.
#[cfg(feature = "parallel")]
struct LeftOnOtherThreads {
    pieces: usize,
    /// How deep each thread wrote.
    used_bytes: Vec<usize>,
}

#[cfg(feature = "parallel")]
fn left_on_other_threads(call: LibraryCall, call_name: &str) -> LeftOnOtherThreads {
    let mut left = LeftOnOtherThreads {
        pieces: 0,
        used_bytes: Vec::new(),
    };
    for engine in every_engine() {
        let mut subject = Subject::prepare(engine);
        let secrets = secrets_of(&subject.seed, subject.structure);
        let stacks = stacks_of_the_threads_opened_by(|| call(&mut subject));
        assert!(!stacks.is_empty(), "{call_name} opened no thread");
        let hidden = HiddenPieces::of_secrets(Piece::EightBytes, &secrets, &subject.signature);
        for stack in stacks {
            let painted_bytes = stack.iter().take_while(|byte| **byte == PAINT_BYTE).count();
            // Below, there is only paint: no secret is in it, and searching it takes most of the time.
            let written = &stack[painted_bytes..];
            left.used_bytes.push(written.len());
            left.pieces += hidden.found_in(written, written.len()).total_pieces();
        }
    }
    left
}

/// The calls for which the library opens threads.
#[cfg(feature = "parallel")]
const CALLS_WITH_THREADS: [(LibraryCall, &str); 4] = [
    (call_generate_keys, "generate_keys"),
    (call_consistency_check_with, "is_consistent_with"),
    (call_sign_stateless, "sign_stateless"),
    (call_signer_new, "Signer::new"),
];

fn pieces_left_with_tree(
    tree: (TreeShape, u8),
    call: LibraryCall,
    call_name: &str,
    scrubbing: Scrubbing,
) -> usize {
    let mut pieces = 0;
    for engine in every_engine() {
        let mut subject = Subject::prepare_tree(engine, tree);
        let secrets = secrets_of(&subject.seed, subject.structure);
        let stack = run_on_painted_stack(call, &mut subject);
        let findings = search(
            Piece::EightBytes,
            stack.written_by_the_call(),
            stack.call_start_offset,
            &secrets,
            &subject.signature,
        );
        for (name, count) in &findings.pieces_by_secret {
            println!("    {call_name} left {name} on the stack, {count} pieces");
        }
        if let (Some(shallowest), Some(deepest)) = (
            findings.depths_bytes.iter().min(),
            findings.depths_bytes.iter().max(),
        ) {
            println!("    found from {shallowest} to {deepest} bytes below the start of the call");
        }
        println!(
            "    {call_name}, engine {}: {} bytes of stack used",
            engine.name(),
            stack.used_bytes
        );
        check_stack_depth(stack.used_bytes, scrubbing, call_name);
        pieces += findings.total_pieces();
    }
    pieces
}

/// The scrub covers the computation when the computation goes no deeper than the scrub, and the
/// scrub reaches that deep. The first is checked by the control, whose library does not scrub; the
/// second by the library itself. Both measures start above the frame of the public function,
/// which only makes them stricter.
fn check_stack_depth(used_bytes: usize, scrubbing: Scrubbing, call_name: &str) {
    assert!(
        used_bytes <= PROMISED_STACK_BYTES,
        "{call_name} used {used_bytes} bytes of stack, more than the README asks for"
    );
    if cfg!(bitcoin2050_shrincs_control_without_wiping) {
        assert!(
            used_bytes + SMALLEST_MARGIN_BYTES <= LIBRARY_SCRUB_BYTES,
            "{call_name} used {used_bytes} bytes of stack, too close to what the library scrubs"
        );
    } else if scrubbing == Scrubbing::ScrubsTheStack {
        assert!(
            used_bytes >= LIBRARY_SCRUB_BYTES,
            "{call_name} scrubbed only {used_bytes} bytes of stack"
        );
    }
}

#[test]
fn passing_the_search_finds_a_secret_left_on_purpose() {
    let pieces = pieces_left_by(
        call_leaving_a_secret_on_purpose,
        "a copy never wiped",
        Scrubbing::LeavesTheStack,
    );
    assert!(pieces > 0);
}

#[test]
fn passing_the_search_finds_a_secret_left_in_a_register() {
    let pieces = pieces_in_the_registers("a careless call");
    assert!(pieces > 0);
}

/// A single word follows the key as the whole secret does: it is found with each of the three.
#[test]
fn passing_the_search_finds_a_word_left_in_a_register() {
    let pieces = pieces_in_the_registers("a call careless with a word");
    assert!(pieces > 0);
}

/// An address that looks like a piece of the first key looks like none of the others.
#[test]
fn neutral_what_looks_like_a_secret_with_one_key_alone_is_none() {
    assert!(seed_of_key(0).starts_with(&FIRST_WORD_OF_KEY_0));
    let finds = finds_in_the_registers("a call with an address");
    assert!(finds.words > 0);
    assert_eq!(pieces_in_the_registers("a call with an address"), 0);
}

/// Not a test by itself: `finds_with_key` starts it in another process, for one call and one key.
#[test]
fn neutral_another_process_searches_after_one_call_when_it_is_asked() {
    if let Some(call_name) = call_asked_for() {
        tell_the_first_process(&finds_in_the_registers(&call_name).shown);
    }
}

#[test]
#[should_panic(expected = "the call panicked")]
fn breaking_a_call_that_panics_is_reported() {
    let mut subject = Subject::prepare(Sha256Engine::portable());
    run_on_painted_stack(|_subject| panic!("a call that fails"), &mut subject);
}

#[test]
fn inverse_a_call_that_does_nothing_leaves_the_stack_painted() {
    let mut subject = Subject::prepare(Sha256Engine::portable());
    let secrets = secrets_of(&subject.seed, subject.structure);
    let stack = run_on_painted_stack(call_nothing, &mut subject);
    assert!(stack.used_bytes < 4096, "{} bytes used", stack.used_bytes);
    let findings = search(
        Piece::EightBytes,
        stack.written_by_the_call(),
        stack.call_start_offset,
        &secrets,
        &[],
    );
    assert_eq!(findings.total_pieces(), 0);
}

/// The scrub changes no result: what the call made on the painted stack equals what the same
/// call makes on the test's own thread.
#[test]
fn neutral_scrubbing_changes_no_result() {
    for engine in every_engine() {
        let mut subject = Subject::prepare(engine);
        run_on_painted_stack(call_sign_stateless, &mut subject);
        let direct = sign_stateless_with_engine(engine, MESSAGE, b"", &subject.secret_key, None)
            .expect("a short message signs");
        assert_eq!(subject.signature, direct.as_bytes());
    }
}

/// The chain starts computed by the test are those the library computes: a signature at counter 0
/// reveals the starts of the chains it signs at index 0.
#[test]
fn derived_the_secrets_searched_for_are_those_of_the_library() {
    let mut subject = Subject::prepare(Sha256Engine::portable());
    call_sign_stateful(&mut subject);
    let secrets = secrets_of(&subject.seed, subject.structure);
    let revealed_values = values_in(&subject.signature);
    let revealed_starts = secrets
        .iter()
        .filter(|secret| revealed_values.contains(secret.bytes.as_slice()))
        .count();
    assert!(
        revealed_starts > 0,
        "no computed chain start appears in the signature"
    );
}

#[test]
fn derived_the_scrub_size_is_the_one_of_the_library() {
    let source_path = concat!(env!("CARGO_MANIFEST_DIR"), "/../src/secret.rs");
    let source = std::fs::read_to_string(source_path).expect("the library source is beside");
    assert!(source.contains(LIBRARY_SCRUB_SOURCE_LINE));
}

/// The marks see a register that nothing cleaned.
#[test]
fn inverse_a_call_that_does_nothing_leaves_marks_in_the_registers() {
    let changeable = registers_a_function_may_change().len();
    let not_changed = registers_not_changed_by(call_nothing).len();
    assert!(
        not_changed * 2 > changeable,
        "{not_changed} of {changeable}"
    );
}

/// What this test holds in its own registers is not what a call leaves: the call starts without it.
#[test]
fn neutral_a_call_starts_with_a_mark_in_the_registers_that_it_must_give_back() {
    let mut found = [0; KEPT_REGISTERS];
    registers_after(
        note_kept_registers,
        found.as_mut_ptr().cast(),
        REGISTER_MARK,
    );
    assert_eq!(found, [REGISTER_MARK; KEPT_REGISTERS]);
}

#[cfg(not(bitcoin2050_shrincs_control_without_wiping))]
mod with_wiping {
    use super::{
        SECRETS_BYTES, Scrubbing, Sha256Engine, Subject, call_clean_registers,
        call_consistency_check, call_consistency_check_with, call_generate_keys, call_public_key,
        call_read_secret_key, call_refused_sign_stateless, call_sign_stateful, call_sign_stateless,
        call_signer_new, call_signer_sign_stateful, call_signer_sign_stateless,
        call_state_record_create, call_state_reserve, call_write_secret_key,
        pieces_in_the_registers, pieces_left_by, pieces_left_with_a_balanced_tree,
        registers_not_changed_by, secrets_given_back_by,
    };

    /// So whatever a computation leaves in a register, the cleaning that follows it takes away.
    #[test]
    fn derived_the_cleaning_changes_every_register() {
        assert_eq!(
            registers_not_changed_by(call_clean_registers),
            Vec::<String>::new()
        );
    }

    #[test]
    fn derived_making_a_key_leaves_no_secret_in_the_registers() {
        assert_eq!(pieces_in_the_registers("generate_keys"), 0);
    }

    #[test]
    fn derived_signing_with_a_state_leaves_no_secret_in_the_registers() {
        assert_eq!(pieces_in_the_registers("sign_stateful"), 0);
    }

    #[test]
    fn derived_signing_without_state_leaves_no_secret_in_the_registers() {
        assert_eq!(pieces_in_the_registers("sign_stateless"), 0);
    }

    /// A signer that keeps its trees goes other ways than the functions that keep nothing.
    #[test]
    fn derived_a_signer_leaves_no_secret() {
        let calls = [
            (call_signer_new as fn(&mut _), "Signer::new"),
            (call_signer_sign_stateful, "Signer::sign_stateful"),
            (call_signer_sign_stateless, "Signer::sign_stateless"),
        ];
        for (call, call_name) in calls {
            assert_eq!(pieces_in_the_registers(call_name), 0, "{call_name}");
            let on_the_stack = pieces_left_by(call, call_name, Scrubbing::ScrubsTheStack);
            assert_eq!(on_the_stack, 0, "{call_name}");
        }
    }

    #[test]
    fn derived_no_other_call_leaves_a_secret_in_the_registers() {
        let calls = [
            "public_key",
            "StateRecord::new",
            "StateRecord::reserve",
            "SecretKey::from_bytes",
            "SecretKey::write_to",
            "wipe",
            "is_consistent",
            "is_consistent_with",
        ];
        for call_name in calls {
            assert_eq!(pieces_in_the_registers(call_name), 0, "{call_name}");
        }
    }

    /// Whoever no longer needs a key drops it, and its memory goes back to the system.
    #[test]
    fn derived_a_key_that_is_dropped_gives_back_no_secret() {
        let subject = Subject::prepare(Sha256Engine::fastest());
        let block = secrets_given_back_by(|| drop(subject.secret_key));
        assert_eq!(block, Some([0; SECRETS_BYTES]));
    }

    #[test]
    fn derived_making_a_key_leaves_no_secret_on_the_stack() {
        let pieces = pieces_left_by(
            call_generate_keys,
            "generate_keys",
            Scrubbing::ScrubsTheStack,
        );
        assert_eq!(pieces, 0);
    }

    #[test]
    fn derived_signing_with_a_state_leaves_no_secret_on_the_stack() {
        let pieces = pieces_left_by(
            call_sign_stateful,
            "sign_stateful",
            Scrubbing::ScrubsTheStack,
        );
        assert_eq!(pieces, 0);
    }

    #[test]
    fn derived_signing_without_state_leaves_no_secret_on_the_stack() {
        let pieces = pieces_left_by(
            call_sign_stateless,
            "sign_stateless",
            Scrubbing::ScrubsTheStack,
        );
        assert_eq!(pieces, 0);
    }

    #[test]
    fn derived_a_refused_signature_leaves_no_secret() {
        let call_name = "sign_stateless, refused";
        let in_the_registers = pieces_in_the_registers(call_name);
        assert_eq!(in_the_registers, 0);
        let on_the_stack = pieces_left_by(
            call_refused_sign_stateless,
            call_name,
            Scrubbing::ScrubsTheStack,
        );
        assert_eq!(on_the_stack, 0);
    }

    #[test]
    fn derived_reading_a_key_leaves_no_secret_on_the_stack() {
        let calls = [
            (
                call_public_key as fn(&mut _),
                "public_key",
                Scrubbing::LeavesTheStack,
            ),
            (
                call_state_record_create,
                "StateRecord::new",
                Scrubbing::ScrubsTheStack,
            ),
            (
                call_state_reserve,
                "StateRecord::reserve",
                Scrubbing::LeavesTheStack,
            ),
            (
                call_read_secret_key,
                "SecretKey::from_bytes",
                Scrubbing::ScrubsTheStack,
            ),
            (
                call_write_secret_key,
                "SecretKey::write_to",
                Scrubbing::ScrubsTheStack,
            ),
            (
                call_consistency_check,
                "is_consistent",
                Scrubbing::ScrubsTheStack,
            ),
            (
                call_consistency_check_with,
                "is_consistent_with",
                Scrubbing::ScrubsTheStack,
            ),
        ];
        for (call, call_name, scrubbing) in calls {
            assert_eq!(pieces_left_by(call, call_name, scrubbing), 0, "{call_name}");
        }
    }

    #[test]
    fn derived_a_balanced_tree_leaves_no_secret_on_the_stack() {
        for (call_name, pieces) in pieces_left_with_a_balanced_tree() {
            assert_eq!(pieces, 0, "{call_name}");
        }
    }

    /// A thread that ends gives its stack back to the system, as it is: each one writes over it first, as deep as the
    /// functions that the program calls.
    #[cfg(feature = "parallel")]
    #[test]
    fn derived_the_threads_of_the_library_write_over_their_stacks() {
        for (call, call_name) in super::CALLS_WITH_THREADS {
            let left = super::left_on_other_threads(call, call_name);
            assert_eq!(left.pieces, 0, "{call_name}");
            let shallowest = left.used_bytes.iter().min();
            assert!(
                shallowest.is_some_and(|used_bytes| *used_bytes >= super::LIBRARY_SCRUB_BYTES),
                "{call_name}: a thread wrote over {shallowest:?} bytes"
            );
        }
    }
}

/// The control: a library that wipes nothing. The functions that compute with the secrets leave some of them; the
/// others only copy them, and the optimiser may drop a copy nobody reads.
///
/// What one function leaves depends on the compiler, for what runs last may write over it: they are asked
/// together. `pieces_left_by` also refuses a call that goes deeper than what the library overwrites.
#[cfg(bitcoin2050_shrincs_control_without_wiping)]
mod without_wiping {
    use super::{
        SECRETS_BYTES, Scrubbing, Sha256Engine, Subject, call_clean_registers,
        call_consistency_check, call_generate_keys, call_public_key, call_read_secret_key,
        call_refused_sign_stateless, call_sign_stateful, call_sign_stateless, call_signer_new,
        call_signer_sign_stateful, call_signer_sign_stateless, call_state_record_create,
        call_state_reserve, call_wipe_a_copy, call_write_secret_key, pieces_left_by,
        pieces_left_with_a_balanced_tree, registers_not_changed_by, secrets_given_back_by,
    };

    #[test]
    fn breaking_without_wiping_a_dropped_key_gives_back_its_secrets() {
        let subject = Subject::prepare(Sha256Engine::fastest());
        let secrets = subject.seed[..SECRETS_BYTES].to_vec();
        let block = secrets_given_back_by(|| drop(subject.secret_key));
        assert_eq!(block.unwrap(), *secrets);
    }

    #[test]
    fn breaking_without_wiping_the_same_search_finds_the_secrets() {
        let calls = [
            (call_generate_keys as fn(&mut _), "generate_keys"),
            (call_sign_stateful, "sign_stateful"),
            (call_sign_stateless, "sign_stateless"),
            (call_refused_sign_stateless, "sign_stateless, refused"),
            (call_state_record_create, "StateRecord::new"),
            (call_consistency_check, "is_consistent"),
            (call_signer_new, "Signer::new"),
            (call_signer_sign_stateful, "Signer::sign_stateful"),
            (call_signer_sign_stateless, "Signer::sign_stateless"),
        ];
        // Side by side: without optimisation, each of them takes a while.
        let pieces: usize = std::thread::scope(|scope| {
            calls
                .map(|(call, call_name)| {
                    scope.spawn(move || pieces_left_by(call, call_name, Scrubbing::ScrubsTheStack))
                })
                .map(|search| search.join().unwrap())
                .iter()
                .sum()
        });
        assert!(pieces > 0, "nothing was left even without wiping");
    }

    /// It also measures how deep these trees go: a call deeper than what the library overwrites is refused.
    #[test]
    fn breaking_without_wiping_the_secrets_of_a_balanced_tree_are_found() {
        let pieces: usize = pieces_left_with_a_balanced_tree()
            .iter()
            .map(|(_, pieces)| pieces)
            .sum();
        assert!(pieces > 0, "nothing was left even without wiping");
    }

    /// Their work alone goes less deep than what they write over in the library that wipes.
    #[cfg(feature = "parallel")]
    #[test]
    fn breaking_without_wiping_the_threads_leave_their_stacks_as_they_are() {
        for (call, call_name) in super::CALLS_WITH_THREADS {
            let deepest = super::left_on_other_threads(call, call_name)
                .used_bytes
                .into_iter()
                .max();
            assert!(
                deepest.is_some_and(|used_bytes| {
                    used_bytes + super::SMALLEST_MARGIN_BYTES <= super::LIBRARY_SCRUB_BYTES
                }),
                "{call_name}: a thread used {deepest:?} bytes"
            );
        }
    }

    #[test]
    fn breaking_without_wiping_the_registers_keep_their_marks() {
        assert_ne!(
            registers_not_changed_by(call_clean_registers),
            Vec::<String>::new()
        );
    }

    #[test]
    fn breaking_a_call_deeper_than_what_is_overwritten_is_refused() {
        let calls = [
            (call_public_key as fn(&mut _), "public_key"),
            (call_state_reserve, "StateRecord::reserve"),
            (call_read_secret_key, "SecretKey::from_bytes"),
            (call_write_secret_key, "SecretKey::write_to"),
            (call_wipe_a_copy, "wipe"),
        ];
        for (call, call_name) in calls {
            pieces_left_by(call, call_name, Scrubbing::ScrubsTheStack);
        }
    }
}
