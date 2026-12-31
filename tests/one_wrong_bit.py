# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
"""Makes one bit wrong, in SHA-256 or in the secret key, and says what comes out of each kind of signature.

Usage: python3 -I tests/one_wrong_bit.py <empty folder> [number of wrong bits, 600 unless you say otherwise]

The crate computes a signature without a state twice, and gives it only if both are the same. This shows why: computed
once, most of the wrong bits give a wrong signature that `verify` accepts. A signature with a state is computed once,
then verified: here each hash that it takes comes out wrong in turn, one bit in each of its eight words. The number of
wrong bits is that of the first kind.

The change is made in a copy of the crate, in the folder given: the crate itself has no way to compute wrong. The
program ends with an error if one wrong signature is given, or if none would have been without the second computation or
without the verification. It takes a few minutes.

A wrong bit in the key is another matter: two computations start from it, and agree. The program changes each bit of the
82 bytes of a key in turn, and shows what two computations that agree would give, then what the crate gives, without a
state and with one. It ends with an error if a signature is given that the public key held by the changed key does not
accept.
"""

import os
import pathlib
import shutil
import subprocess
import sys

CRATE = pathlib.Path(__file__).resolve().parent.parent
NOT_COPIED = shutil.ignore_patterns("target", ".git", "fuzz", "wiping-test")
WRONG_BITS = 600

COUNTER = '''//! One bit of the output of one chosen compression comes out wrong.
use std::cell::Cell;

std::thread_local! {
    /// How many compressions are left before the wrong one, and which bit of its output is wrong.
    static WRONG: Cell<Option<(u64, u32)>> = const { Cell::new(None) };
    static SEEN: Cell<u64> = const { Cell::new(0) };
}

/// The compression that `after` others precede will give a wrong bit.
pub fn plan(after: u64, bit: u32) {
    WRONG.set(Some((after, bit)));
}

/// No wrong bit any more.
pub fn stop() {
    WRONG.set(None);
}

/// The compressions seen since the last call.
pub fn seen() -> u64 {
    SEEN.replace(0)
}

/// Of `count` compressions that just ran, the one that is wrong, and its bit.
pub(crate) fn among(count: usize) -> Option<(usize, u32)> {
    let count = count as u64;
    SEEN.set(SEEN.get() + count);
    let (after, bit) = WRONG.get()?;
    if after >= count {
        WRONG.set(Some((after - count, bit)));
        return None;
    }
    WRONG.set(None);
    Some((after as usize, bit))
}

/// Makes a bit of a state wrong.
pub(crate) fn in_state(state: &mut [u32; 8], bit: u32) {
    state[(bit / 32) as usize] ^= 1 << (bit % 32);
}

/// Makes a bit of an output wrong. The second half of the state is not in it.
pub(crate) fn in_output(output: &mut [u8; 16], bit: u32) {
    if let Some(byte) = output.get_mut((bit / 8) as usize) {
        *byte ^= 1 << (bit % 8);
    }
}
'''

OTHER_SIGNERS = '''
/// What a signer would give that computes once: refused only when the last root is not that of the key.
pub fn computed_once(message: &[u8], secret_key: &SecretKey) -> Option<Signature> {
    let context = checked_inputs(message.len() as u64, b"").ok()?;
    let bound = BoundMessage::new(context, &secret_key.stateful_root, message);
    let signer = StatelessSigner {
        engine: Sha256Engine::portable(),
        secret_key,
        bound: &bound,
        randomness: &secret_key.public_seed,
    };
    let mut signature = SignatureWriter::new();
    let top_tree = signer.write(TopTree::ToCompute, &mut signature).ok()?;
    (top_tree.root == secret_key.stateless_root).then(|| signature.finish())
}

/// What a signer would give that compares two computations, and nothing else.
pub fn compared_only(message: &[u8], secret_key: &SecretKey) -> Option<Signature> {
    let context = checked_inputs(message.len() as u64, b"").ok()?;
    let bound = BoundMessage::new(context, &secret_key.stateful_root, message);
    let signer = StatelessSigner {
        engine: Sha256Engine::fastest(),
        secret_key,
        bound: &bound,
        randomness: &secret_key.public_seed,
    };
    let mut first = SignatureWriter::new();
    signer.write(TopTree::ToCompute, &mut first).ok()?;
    given_only_if_it_comes_again(&first.finish(), |second| {
        let _ = signer.write(TopTree::ToCompute, second);
    })
    .ok()
}

/// The signature with a state that the first leaf writes, before it is verified.
pub fn written_with_a_state(message: &[u8], secret_key: &SecretKey) -> Option<Signature> {
    let context = checked_inputs(message.len() as u64, b"").ok()?;
    let bound = BoundMessage::new(context, &secret_key.stateless_root, message);
    let mut hashes = TweakableHash::new(HashEngine::new(Sha256Engine::portable()), &secret_key.public_seed);
    let leaf = secret_key.structure.leaf_for_counter(0)?;
    write_stateful(&mut hashes, secret_key, leaf, &bound, None).ok()
}

/// The one that the crate gives.
pub fn given_with_a_state(message: &[u8], secret_key: &SecretKey) -> Option<Signature> {
    let first_leaf = StateReservation { counter: 0, public_key: secret_key.public_key().to_bytes() };
    sign_stateful_with_engine(Sha256Engine::portable(), message, b"", secret_key, first_leaf).ok()
}
'''

# Where the engine without instructions ends its compressions: (file, text, text with the wrong bit).
CHANGES = (
    ("src/engine.rs", """            EngineKind::Portable => sha256_portable_lanes::compress_lanes(states, block_groups),
""", """            EngineKind::Portable => {
                sha256_portable_lanes::compress_lanes(states, block_groups);
                if let Some((which, bit)) = crate::wrong_bit::among(LANES * block_groups.len()) {
                    crate::wrong_bit::in_state(&mut states[which % LANES], bit);
                }
            }
"""),
    ("src/engine.rs", """            EngineKind::Portable => sha256_portable::compress_block(state, block),
""", """            EngineKind::Portable => {
                sha256_portable::compress_block(state, block);
                if let Some((_, bit)) = crate::wrong_bit::among(1) {
                    crate::wrong_bit::in_state(state, bit);
                }
            }
"""),
    ("src/engine.rs", """                sha256_portable::compress_block(state, block);
                self.count(1);
""", """                sha256_portable::compress_block(state, block);
                self.count(1);
                if let Some((_, bit)) = crate::wrong_bit::among(1) {
                    crate::wrong_bit::in_state(state, bit);
                }
"""),
    ("src/engine.rs", """                sha256_portable::compress_block(&mut state, block);
                truncated_digest(&state)
""", """                sha256_portable::compress_block(&mut state, block);
                if let Some((_, bit)) = crate::wrong_bit::among(1) {
                    crate::wrong_bit::in_state(&mut state, bit);
                }
                truncated_digest(&state)
"""),
    ("src/engine.rs", """            outputs[done] = truncated_digest(&state);
        }
""", """            outputs[done] = truncated_digest(&state);
        }
        if let Some((which, bit)) = crate::wrong_bit::among(blocks.len()) {
            crate::wrong_bit::in_output(&mut outputs[which], bit);
        }
"""),
    ("src/lib.rs", "\nmod address;", "\npub mod wrong_bit;\nmod address;"),
    ("src/lib.rs", "    no_std\n", "    allow(unused)\n"),
    ("src/lib.rs", "extern crate core as std;", "const _: () = ();"),
)

TRIAL = '''use std::collections::BTreeSet;
use std::ops::AddAssign;

use bitcoin2050_shrincs::sign::{compared_only, computed_once, given_with_a_state, written_with_a_state};
use bitcoin2050_shrincs::{FxmssStructure, SecretKey, Sha256Engine, Signature, StateError, StateRecord, TreeShape};
use bitcoin2050_shrincs::{generate_keys, sign_stateful, sign_stateless, sign_stateless_with_engine, verify, wrong_bit};

/// The message signed with each changed key.
const ANY_MESSAGE: &[u8] = b"any message";
/// Several blocks of SHA-256: the message of a signature with a state is hashed twice by the signer.
const LONG_MESSAGE: &[u8] = &[0; 1000];
/// The bits of a hash value, and those of a whole output of SHA-256.
const VALUE_BITS: u64 = 128;
const WORD_BITS: u64 = 32;
const WORD_COUNT: u64 = 8;

fn next(random: &mut u64) -> u64 {
    *random ^= *random << 13;
    *random ^= *random >> 7;
    *random ^= *random << 17;
    *random
}

fn first_random(part: u64) -> u64 {
    (part + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15)
}

/// A key whose tree has this depth, from a seed that is always the same.
fn key(depth: u8) -> SecretKey {
    generate_keys(&[0x2a; 48], FxmssStructure::new(TreeShape::Unbalanced, depth).unwrap())
}

fn is_accepted(message: &[u8], signature: &Signature, secret_key: &SecretKey) -> bool {
    let public_key = secret_key.public_key().to_bytes();
    verify(message, signature.as_bytes(), b"", &public_key).is_ok()
}

/// Does the parts of a trial, each on its thread, and gives what they give.
fn on_threads<Found: Send>(parts: u64, trial: impl Fn(u64) -> Found + Sync) -> Vec<Found> {
    std::thread::scope(|scope| {
        let trial = &trial;
        let running: Vec<_> = (0..parts).map(|part| scope.spawn(move || trial(part))).collect();
        running.into_iter().map(|part| part.join().unwrap()).collect()
    })
}

/// Counts of wrong signatures: those of a signer that checks nothing, and those of the crate.
#[derive(Default)]
struct Wrong {
    tried: u64,
    unchecked: u64,
    given: u64,
}

impl AddAssign for Wrong {
    fn add_assign(&mut self, other: Wrong) {
        self.tried += other.tried;
        self.unchecked += other.unchecked;
        self.given += other.given;
    }
}

fn total(counts: Vec<Wrong>) -> Wrong {
    let mut total = Wrong::default();
    for count in counts {
        total += count;
    }
    total
}

fn computed_twice(message: &[u8], secret_key: &SecretKey) -> Option<Vec<u8>> {
    let given = sign_stateless_with_engine(Sha256Engine::portable(), message, b"", secret_key, None);
    given.ok().map(|signature| signature.as_bytes().to_vec())
}

fn try_without_a_state(secret_key: &SecretKey, wrong_bits: u64, mut random: u64) -> Wrong {
    // As many for any message, but for a few.
    wrong_bit::seen();
    computed_twice(ANY_MESSAGE, secret_key).unwrap();
    let compressions_of_both = wrong_bit::seen();
    let mut wrong = Wrong::default();
    for _ in 0..wrong_bits {
        let message = next(&mut random).to_le_bytes();
        wrong_bit::seen();
        let right = computed_once(&message, secret_key).unwrap().as_bytes().to_vec();
        let compressions_of_one = wrong_bit::seen();
        let bit = (next(&mut random) % VALUE_BITS) as u32;

        wrong_bit::plan(next(&mut random) % compressions_of_one, bit);
        let once = computed_once(&message, secret_key);
        wrong_bit::stop();
        let is_wrong_and_accepted =
            |given: Signature| given.as_bytes() != right && is_accepted(&message, &given, secret_key);
        wrong.unchecked += u64::from(once.is_some_and(is_wrong_and_accepted));

        wrong_bit::plan(next(&mut random) % compressions_of_both, bit);
        let twice = computed_twice(&message, secret_key);
        wrong_bit::stop();
        wrong.given += u64::from(twice.is_some_and(|given| given != right));
        wrong.tried += 1;
    }
    wrong
}

/// Every compression of a signature in turn, one part out of `parts` here, and one bit in each word of its output.
fn try_with_a_state(secret_key: &SecretKey, part: u64, parts: u64) -> Wrong {
    wrong_bit::seen();
    given_with_a_state(LONG_MESSAGE, secret_key).unwrap();
    let compressions_of_one = wrong_bit::seen();
    let gives_a_wrong_one = |sign: fn(&[u8], &SecretKey) -> Option<Signature>, compression: u64, bit: u32| {
        wrong_bit::plan(compression, bit);
        let signature = sign(LONG_MESSAGE, secret_key);
        wrong_bit::stop();
        signature.is_some_and(|given| !is_accepted(LONG_MESSAGE, &given, secret_key))
    };
    let mut random = first_random(part);
    let mut wrong = Wrong::default();
    for compression in (part..compressions_of_one).step_by(parts as usize) {
        for word in 0..WORD_COUNT {
            let bit = (WORD_BITS * word + next(&mut random) % WORD_BITS) as u32;
            wrong.unchecked += u64::from(gives_a_wrong_one(written_with_a_state, compression, bit));
            wrong.given += u64::from(gives_a_wrong_one(given_with_a_state, compression, bit));
            wrong.tried += 1;
        }
    }
    wrong
}

/// What was given for a changed key, and who accepts it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Given {
    NotRead,
    RefusedByTheState,
    Refusal,
    GoodSignature,
    GoodForTheChangedKeyAlone,
    WrongSignature,
}

impl Given {
    fn of(signature: Option<Signature>, changed_key: &SecretKey, true_key: &SecretKey) -> Given {
        let Some(signature) = signature else {
            return Given::Refusal;
        };
        let is_accepted_by = |key: &SecretKey| is_accepted(ANY_MESSAGE, &signature, key);
        match (is_accepted_by(changed_key), is_accepted_by(true_key)) {
            (true, true) => Given::GoodSignature,
            (true, false) => Given::GoodForTheChangedKeyAlone,
            (false, _) => Given::WrongSignature,
        }
    }

    /// What the changed key gives with the state of the true one.
    fn with_the_state(true_record: [u8; 96], changed_key: &SecretKey, true_key: &SecretKey) -> Given {
        let reservation = match StateRecord::from_bytes(true_record).reserve(changed_key) {
            Ok(reservation) => reservation,
            Err(refusal) => {
                assert_eq!(refusal, StateError::AnotherKey);
                return Given::RefusedByTheState;
            }
        };
        let signature = sign_stateful(ANY_MESSAGE, b"", changed_key, reservation).ok();
        Given::of(signature, changed_key, true_key)
    }

    fn text(self) -> &'static str {
        match self {
            Given::NotRead => "a key that is not read",
            Given::RefusedByTheState => "refused by the state",
            Given::Refusal => "refused",
            Given::GoodSignature => "a good signature",
            Given::GoodForTheChangedKeyAlone => "good for the public key that the changed key holds",
            Given::WrongSignature => "a WRONG signature",
        }
    }
}

/// What the eight bits of a byte give, in turn: two computations that agree, the crate without a state, with one.
type OutcomesOfAByte = [BTreeSet<Given>; 3];

fn outcomes_of_byte(true_key: &SecretKey, true_record: [u8; 96], offset: usize) -> OutcomesOfAByte {
    let mut outcomes = OutcomesOfAByte::default();
    for bit in 0..8 {
        let mut bytes = true_key.to_bytes();
        bytes[offset] ^= 1 << bit;
        let of_this_bit = match SecretKey::from_bytes(&bytes) {
            Err(_) => [Given::NotRead; 3],
            Ok(changed_key) => {
                let compared = compared_only(ANY_MESSAGE, &changed_key);
                let signed = sign_stateless(ANY_MESSAGE, b"", &changed_key, None).ok();
                [
                    Given::of(compared, &changed_key, true_key),
                    Given::of(signed, &changed_key, true_key),
                    Given::with_the_state(true_record, &changed_key, true_key),
                ]
            }
        };
        for (kind, given) in outcomes.iter_mut().zip(of_this_bit) {
            kind.insert(given);
        }
    }
    outcomes
}

/// Each bit of the key, in turn. The depth of the tree is 3.
fn try_wrong_bits_in_the_key(threads: u64) {
    let true_key = key(3);
    let true_record = StateRecord::new(&true_key).unwrap().to_bytes();
    let key_bytes = true_key.to_bytes().len();
    let mut outcomes: Vec<(usize, OutcomesOfAByte)> = on_threads(threads, |part| {
        let offsets = (part as usize..key_bytes).step_by(threads as usize);
        offsets.map(|offset| (offset, outcomes_of_byte(&true_key, true_record, offset))).collect::<Vec<_>>()
    })
    .into_iter()
    .flatten()
    .collect();
    outcomes.sort();
    println!(
        "one wrong bit in the key: its byte; what two computations that agree give; what the crate gives; with a state"
    );
    for run in outcomes.chunk_by(|(_, one), (_, next)| one == next) {
        let (first, last) = (run[0].0, run[run.len() - 1].0);
        let place = if first == last { format!("{first:>8}") } else { format!("{first:>2} to {last:>2}") };
        let texts = run[0].1.each_ref().map(|kind| {
            let texts: Vec<_> = kind.iter().map(|given| given.text()).collect();
            texts.join(" or ")
        });
        println!("{place}: {}", texts.join("; "));
    }
    let gives_a_wrong_one =
        |kind: usize| outcomes.iter().any(|(_, outcomes)| outcomes[kind].contains(&Given::WrongSignature));
    assert!(gives_a_wrong_one(0), "the trial shows nothing");
    assert!(!gives_a_wrong_one(1) && !gives_a_wrong_one(2), "a signature is given that the key itself does not accept");
}

fn main() {
    let words: Vec<u64> = std::env::args().skip(1).map(|word| word.parse().unwrap()).collect();
    let (wrong_bits, threads) = (words[0], words[1]);

    let small_key = key(1);
    let parts = threads.min(wrong_bits);
    let stateless = total(on_threads(parts, |part| {
        let share = wrong_bits / parts + u64::from(part < wrong_bits % parts);
        try_without_a_state(&small_key, share, first_random(part))
    }));
    println!("{} signatures, one wrong bit in each", stateless.tried);
    println!("computed once: {} wrong signatures that `verify` accepts", stateless.unchecked);
    println!("computed twice: {} wrong signatures given", stateless.given);
    let is_shown = stateless.given == 0 && stateless.unchecked > 0;
    assert!(is_shown, "the second computation does not do what the README says");

    let signing_key = key(3);
    let stateful = total(on_threads(threads, |part| try_with_a_state(&signing_key, part, threads)));
    println!("with a state: {} signatures, one wrong bit in each, in every hash in turn", stateful.tried);
    println!("before they are verified: {} wrong signatures", stateful.unchecked);
    println!("verified, as the crate does: {} wrong signatures given", stateful.given);
    let is_shown = stateful.given == 0 && stateful.unchecked > 0;
    assert!(is_shown, "the verification of a signature with a state does not do what the README says");

    try_wrong_bits_in_the_key(threads);
}
'''


def changed_copy(folder):
    """The crate in `folder`, with the wrong bit."""
    copy = folder / "crate"
    shutil.copytree(CRATE, copy, ignore=NOT_COPIED)
    for name, old, new in CHANGES:
        text = (copy / name).read_text(encoding="utf-8")
        if text.count(old) != 1:
            raise SystemExit(f"{name} no longer holds, once, the text to change:\n{old}")
        (copy / name).write_text(text.replace(old, new), encoding="utf-8")
    (copy / "src/wrong_bit.rs").write_text(COUNTER, encoding="utf-8")
    with (copy / "src/sign.rs").open("a", encoding="utf-8") as sign:
        sign.write(OTHER_SIGNERS)
    library = (copy / "src/lib.rs").read_text(encoding="utf-8")
    (copy / "src/lib.rs").write_text(library.replace("\nmod sign;", "\npub mod sign;"), encoding="utf-8")
    (copy / "examples").mkdir(exist_ok=True)
    (copy / "examples/one_wrong_bit.rs").write_text(TRIAL, encoding="utf-8")
    return copy


def main():
    if len(sys.argv) not in (2, 3):
        raise SystemExit(__doc__)
    folder = pathlib.Path(sys.argv[1]).resolve()
    folder.mkdir(parents=True, exist_ok=True)
    if any(folder.iterdir()):
        raise SystemExit(f"{folder} is not empty")
    wrong_bits = int(sys.argv[2]) if len(sys.argv) == 3 else WRONG_BITS
    threads = os.cpu_count() or 1
    command = ["cargo", "run", "--release", "--quiet", "--example", "one_wrong_bit", "--", str(wrong_bits), str(threads)]
    environment = {**os.environ, "CARGO_TARGET_DIR": str(folder / "target"), "RUSTFLAGS": "--cap-lints=allow"}
    raise SystemExit(subprocess.run(command, cwd=changed_copy(folder), env=environment, check=False).returncode)


if __name__ == "__main__":
    main()
