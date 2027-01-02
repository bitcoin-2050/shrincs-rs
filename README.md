# bitcoin2050-shrincs

[![tests](https://github.com/bitcoin-2050/shrincs-rs/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/bitcoin-2050/shrincs-rs/actions/workflows/tests.yml) [![crates.io](https://img.shields.io/crates/v/bitcoin2050-shrincs)](https://crates.io/crates/bitcoin2050-shrincs) [![docs.rs](https://img.shields.io/docsrs/bitcoin2050-shrincs)](https://docs.rs/bitcoin2050-shrincs) [![license](https://img.shields.io/badge/license-MIT-blue)](https://github.com/bitcoin-2050/shrincs-rs/blob/main/LICENSE)

![bitcoin2050-shrincs signs a file with SHA-256 alone, in Rust: no known quantum algorithm breaks such a signature, and the first ones have 548 bytes.](https://bitcoin2050.org/pictures/shrincs-rs/cover.svg)

Signatures made to resist quantum computers: their security rests on SHA-256 alone, and no known quantum algorithm breaks it. This is SHRINCS, the scheme of [BIP 363](https://github.com/SHRINCS/shrincs-bip/blob/dfc4508/SHRINCS.md), in Rust: it makes keys, signs and verifies. No dependency, no `unsafe` code in the default build, and no operating system needed.

A 64-bit ARM processor checks a short signature in 4.0 µs with its SHA-256 instructions, where Ed25519 takes 21 µs, and in 25 µs without them. The public key has 48 bytes. A small device can check its own updates, with [28 KB of code](#on-a-small-device).

```sh
cargo add bitcoin2050-shrincs getrandom
```

Paste this in `src/main.rs`, then `cargo run --release`:

```rust,no_run
use bitcoin2050_shrincs::{FxmssStructure, TreeShape, generate_keys, sign_stateless, verify, wipe};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 48 random bytes of the operating system, never of a clock or a counter, make the key.
    let mut seed = [0; 48];
    getrandom::fill(&mut seed)?;
    let secret_key = generate_keys(&seed, FxmssStructure::new(TreeShape::Unbalanced, 255)?);
    wipe(&mut seed);

    // What this signature is for: the same words on both sides, 255 bytes at most.
    let context = b"my-program v1";
    let signature = sign_stateless(b"a message", context, &secret_key, None)?;

    // On the other side, with your public key: 48 bytes, for everyone.
    let public_key = secret_key.public_key().to_bytes();
    verify(b"a message", signature.as_bytes(), context, &public_key)?;
    println!("a good signature of {} bytes", signature.as_bytes().len());
    Ok(())
}
```

```text
a good signature of 5777 bytes
```

This key is lost when the program ends: [keep it in a file](#keep-a-key-and-read-it-back). Without `--release`, the program takes several seconds.

| You want to | Look at |
| --- | --- |
| keep your key, and read it back | [keep a key](#keep-a-key-and-read-it-back) |
| sign a file, a release, an update | [sign a file](#sign-a-file) |
| have shorter signatures, from 548 bytes | [with or without a state](#with-or-without-a-state), then [the one rule](#sign-with-a-state-short-signatures-one-rule) |
| sign often, tickets or messages | [sign often](#sign-often) |
| check a signature in a web page | [WebAssembly](#check-a-signature-in-a-web-page) |
| check updates on a small device | [without an operating system](#on-a-small-device) |
| go faster, with the instructions of the processor | [two features](#go-faster) |
| know what can go wrong | [before you count on it](#what-can-go-wrong) |
| compare it with other signatures | [beside the others](#beside-the-others) |

**Want a whole program?** The [cookbook](https://bitcoin2050.org/cookbook/shrincs/) has whole programs made with this crate, to run as they are and to take in your project: [recipes](#recipes).

When `verify` refuses, `error.explanation()` says in words what it means: "this signature is not that of this message, in this context, by this key". The error itself names the step where the signature failed.

Three names of the BIP come back in the types and in the documentation. **FXMSS** is the tree of the short signatures: its root is in the public key. **WOTS+C** is the signature that each of its leaves makes once. **FORS** is what signs the message when there is no state.

The last argument of `sign_stateless` is `None`, and the same message always gets the same signature, or `Some(&random)` with 16 fresh random bytes, which protects better a device that an attacker can watch while it signs.

**If you sign often**, tickets, parcels or messages, make a key of 65,536 signatures: `TreeShape::Balanced` and 16. Each signature has 789 bytes, few enough for a QR code. With `arm-sha2`, it takes 12 µs with a [`Signer`](#sign-often), which keeps 2.1 MB of memory, and 4.5 µs to verify; the key takes half a second to make, once.

**BIP 363 is a draft (version 0.2.0, `SHRINCS/shrincs-bip@dfc4508`).** What you sign with a version 1.0, every version 1.0 verifies. A later version, made for a later draft, may refuse it: write the version beside your signatures.

**Its level.** The BIP aims at the first of the five security levels of NIST: 128 bits against an ordinary computer, 64 against a quantum one. NIST defines this level by the work that it takes to find an AES-128 key. A signature made without a state follows SLH-DSA (FIPS 205), a standard of NIST, with other parameters that are not in the standard. The signatures with a state are the BIP's own.

| Verify | Size | With `arm-sha2` | Default build |
| --- | ---: | ---: | ---: |
| The first signature of a key | 548 bytes | 4.0 µs | 25 µs |
| Its 32nd | 1,047 bytes | 5.1 µs | 29 µs |
| Its longest, the last | 4,615 bytes | 12.3 µs | 54 µs |
| A signature made without state | 5,777 bytes | 25 µs | 152 µs |

| Make and sign | With `arm-sha2` | Default build |
| --- | ---: | ---: |
| Sign without a state | 46 ms | 291 ms |
| Sign with a state | 1.9 ms | 12.5 ms |
| The same, with a [`Signer`](#sign-often) | 0.011 ms | 0.056 ms |
| Make a key, or check one that you read back | 6.2 ms | 40 ms |

`arm-sha2` is a feature of the crate, that uses the SHA-256 instructions of the processor: [go faster](#go-faster). One thread of a 64-bit ARM processor, Rust 1.100.1, the median of five runs; for a signature without a state in the default build, the fastest of 99. Measure the verification yourself: `cargo bench --features arm-sha2`. Built with `lto = "fat"` and `codegen-units = 1`: put both in the `[profile.release]` of your program to get these times.

So it suits what is signed once and checked many times: a release, an update, a licence, a contract. Not a token for each request, nor a cookie: a signature made without a state is longer than a browser takes, 4,096 bytes, and too slow to make thousands of times a second.

## Go faster

The crate can use the instructions of the processor, with a feature for 64-bit ARM processors and one for x86-64:

```sh
cargo add bitcoin2050-shrincs --features arm-sha2,x86-avx2
```

`arm-sha2` takes the SHA-2 instructions. `x86-avx2` takes the SHA instructions of x86-64, and on a processor that lacks them, AVX2, to compute eight hashes at once; `x86-sha-ni` is the first half of it alone. The program asks the processor when it runs, and falls back to plain Rust on one that has none of them. They hold `unsafe` calls into the instructions, two for each family of SHA instructions and one for AVX2; without the features, the crate forbids `unsafe` code. They need the standard library: leave them out for a device without an operating system. Another one, `parallel`, makes keys and signatures on all the cores of the processor, with the threads of the standard library.

## Beside the others

The same key, the same message and the same bytes out, each in turn, on a 64-bit ARM processor, with its instructions for all of them. From the 33rd short signature of an unbalanced key on, `shrincs` 0.2.0 writes the number of the leaf on five bytes or more, where BIP 363 has four at most: each side then refuses the other's. The 256 of `skimp` and of `shrincs-c` are those of this crate. On one thread:

| | This crate | `skimp` 0.4.0 | `shrincs` 0.2.0 |
| --- | ---: | ---: | ---: |
| Verify 548 bytes | **4.0 µs** | 4.6 µs | 9.4 µs |
| Verify 5,777 bytes | **25 µs** | 28 µs | 60 µs |
| Make a key of 256 signatures | **6.2 ms** | 7.0 ms | 17 ms |
| Sign with a state | **1.9 ms** | 2.2 ms | 5.2 ms |
| The same, with the tree kept | **11 µs** | 13 µs | |
| Sign without a state, computed once | **25 ms** | 29 ms | 67 ms |
| Sign without a state, as each one gives it | 46 ms, computed twice: [here is why](#why-a-signature-without-a-state-is-computed-twice) | **29 ms**, once | 67 ms, once |

On its fourteen cores, with the feature `parallel` of both:

| | This crate | `skimp` 0.4.0 |
| --- | ---: | ---: |
| Make a key of 256 signatures | **1.4 ms** | 1.9 ms |
| Sign with a state | **0.41 ms** | 0.55 ms |
| Give a signature without a state | **5.3 ms**, computed twice | 9.9 ms |

Beside the signatures of other schemes, on the same digest:

| | Public key | Signature | Verify | Sign |
| --- | ---: | ---: | ---: | ---: |
| **SHRINCS, with a state** | 48 bytes | from 548 bytes | 4.0 µs | 1.9 ms, 0.011 ms with the tree kept |
| **SHRINCS, without a state** | 48 bytes | 5,777 bytes | 25 µs | 46 ms |
| SLH-DSA-SHA2-128s, `slh-dsa` 0.2.0 | 32 bytes | 7,856 bytes | 73 µs | 69 ms |
| ML-DSA-44, `ml-dsa` 0.1.3 | 1,312 bytes | 2,420 bytes | 21 µs | 0.16 ms |
| Ed25519, `ring` 0.17.14 | 32 bytes | 64 bytes | 21 µs | 0.007 ms |
| ECDSA P-256, `ring` 0.17.14 | 65 bytes | 64 bytes | 30 µs | 0.012 ms |

Where another one, [`skimp`](https://crates.io/crates/skimp) or [`shrincs`](https://crates.io/crates/shrincs), is ahead, and why:

- **Signing without a state, on one thread**: the signature is computed twice. That is a choice, to protect your key.
- **Without its features**, the crate is plain Rust: 25 µs to verify 548 bytes, where `skimp` takes the instructions by itself. That is a choice too: not one line of `unsafe` unless you ask for it.
- **ML-DSA, Ed25519 and ECDSA sign in far less time**, and do not rest on a hash alone. ML-DSA rests on lattices, a younger problem, and the other two on curves, that a large quantum computer breaks.

[`shrincs-c`](https://github.com/21Fruits/shrincs-c), in C, and [`shrincs-rs`](https://github.com/AppliedPQC/shrincs-rs) have the whole scheme too, keys and both kinds of signatures. [`libshrincs`](https://github.com/SHRINCS/libshrincs), in the organisation of the BIP, holds at its commit `e33b4a6` the one-time signature of a leaf, WOTS+C, with proofs of its security, which is not proved here. This crate was written apart, from the text of the BIP, and comes with a machine-checked proof that `verify` accepts [exactly what the BIP accepts](#how-it-was-checked).

Measure it yourself: `cargo bench --features arm-sha2` for `shrincs`, and `python3 speed.py shrincs` in the [cookbook](https://github.com/bitcoin-2050/cookbook) for the others.

### Why a signature without a state is computed twice

A signature without a state goes through five trees. Each one signs the root of the one below with a one-time key: a key that may sign one value, and no other. From two different values signed by the same one, a signature can be forged.

One wrong bit in the processor while a tree is computed gives a wrong root, and the one-time key above signs it. Then the right one, another time. The wrong signature is accepted too, so to verify it before it is given does not show it: BIP 363 says so, under "Computation Faults".

That is why this crate computes the signature twice, and gives it only if both are the same, byte for byte. We chose it: it takes twice the time, and there is no option to leave it out.

[tests/one_wrong_bit.py](tests/one_wrong_bit.py) shows it, in a few minutes: it makes one bit wrong, at random, in each of 600 signatures.

| | Wrong signatures that come out, and that `verify` accepts |
| --- | ---: |
| Computed once | 494 |
| Computed twice, as the crate does | **0** |

```sh
python3 -I tests/one_wrong_bit.py <empty folder>
```

A wrong bit in the key itself is another matter: both computations start from it, and agree. The crate then compares the root that they reach with the one that the key holds, and gives nothing if they differ. The same program shows it, each bit of the 82 bytes of a key changed in turn:

| Bytes of the key | Two computations that agree | What the crate gives |
| --- | --- | --- |
| 0 to 15, 32 to 63: two seeds and the root of these signatures | a wrong signature | **refused**, `InconsistentSecretKey` |
| 16 to 31: the randomness of signatures | a good signature | a good signature |
| 64 and 65: the structure | a good signature | a good signature, or a key that is not read when no tree has that structure |
| 66 to 81: the root of the signatures with a state | good for the public key that the key now holds | the same |

The last line is why [`load`](#keep-a-key-and-read-it-back) checks the key: that root is in your public key, and a signature without a state never computes it.

### Why a signature with a state is computed once, then verified

There is one tree here, and no key above the leaf: the leaf signs one value, right or wrong. A wrong bit then gives a signature that nobody accepts, so the crate verifies it before it gives it, with your message, read again, and your public key. It costs 4 µs with `arm-sha2`, and 25 µs in the default build. When the signature is refused, you get `InconsistentSecretKey`, and the leaf is lost: you have one short signature less.

The same program makes each hash of such a signature wrong in turn, one bit in each of its eight words:

| 22,544 signatures of a message of 1,000 bytes | Wrong signatures that come out |
| --- | ---: |
| Not verified | 7,516 |
| Verified, as the crate does | **0** |

With a key that has changed, one bit at a time, no wrong signature comes out either. The state itself refuses a key whose public part has changed.

## With or without a state

| | `sign_stateless` | `sign_stateful` |
| --- | --- | --- |
| Size of a signature | 5,777 bytes | from 548 bytes |
| How many for one key | 2^40 | 256, for the key above |
| What you keep | the secret key | the secret key, and a counter that must never go back |
| Backups, several machines | yes | no |
| Take it when | in doubt, or when size does not matter | one machine signs, and every byte counts |

A key does both, and `verify` takes both: whoever checks has nothing to know of it, and its answer, `Verified`, says which one it was. If you only sign without a state, the structure of the key above, `Unbalanced` and 255, changes nothing for you.

With a state, take `TreeShape::Unbalanced` in most cases: the first signatures are the shortest, and making the key stays quick. Take `Balanced` when all must have the same size, or when you need more than 256: `Balanced` and 10 gives 1,024 of them.

## Sign often

![The tree of the key is made once and kept in memory: each signature then takes microseconds.](https://bitcoin2050.org/pictures/shrincs-rs/often.svg)

`sign_stateful` makes the whole tree of the key again each time. A program that signs often keeps it, with a `Signer`: a signature then takes microseconds. The bytes are the same.

```rust
use bitcoin2050_shrincs::{FxmssStructure, Signer, TreeShape, generate_keys, verify};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut seed = [0; 48];
    getrandom::fill(&mut seed)?;
    // As much work as making the key, once: it checks the key too.
    let signer = Signer::new(generate_keys(&seed, FxmssStructure::new(TreeShape::Unbalanced, 255)?))?;
    let public_key = signer.secret_key().public_key().to_bytes();

    let mut state = signer.new_state_record(); // once in the life of a key
    for invoice in ["invoice 1", "invoice 2", "invoice 3"] {
        let place = state.reserve(signer.secret_key())?;
        // Here, store `state.to_bytes()`, and wait until it is on the disk: see below.
        let signature = signer.sign_stateful(invoice.as_bytes(), b"invoices", place)?;
        verify(invoice.as_bytes(), signature.as_bytes(), b"invoices", &public_key)?;
    }
    Ok(())
}
```

It keeps 24 KiB for a key of 256 signatures, none of it secret, and a signature that does not lead to the root of the key is refused: a tree that has changed in memory is seen.

## Keep a key, and read it back

The secret key is 82 bytes. Keep them in a file that only its owner reads, and check them when you read them back:

```rust
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use bitcoin2050_shrincs::{FxmssStructure, SecretKey, Sha256Engine, wipe};

fn save(secret_key: &SecretKey, path: &Path) -> Result<(), Box<dyn Error>> {
    let mut bytes = [0; 82];
    secret_key.write_to(&mut bytes);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true); // never over another key
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path)?;
    let written = file.write_all(&bytes).and_then(|()| file.sync_all());
    wipe(&mut bytes);
    Ok(written?)
}

fn load(path: &Path, structure: FxmssStructure) -> Result<SecretKey, Box<dyn Error>> {
    let mut bytes = fs::read(path)?;
    let secret_key = SecretKey::from_bytes(&bytes);
    wipe(&mut bytes);
    let secret_key = secret_key?;
    // With the structure of your keys, as much work as making one: once, when the program starts.
    if !secret_key.is_consistent_with(structure, Sha256Engine::fastest()) {
        return Err("this key is damaged".into());
    }
    Ok(secret_key)
}
```

A public key and a signature are plain bytes: write them in files, or in hexadecimal on a page.

## Sign a file

The message is in memory whole while it is signed. For a file of a few gigabytes, sign its SHA-256 instead, made by the crate `sha2` or by [`bitcoin2050-primitives`](https://github.com/bitcoin-2050/primitives), and say so in the context, `b"SHA-256 of a release v1"` for instance, so that nobody takes one for the other.

The programs that make a key, sign a file with or without a state, and verify it are in the [cookbook](https://bitcoin2050.org/cookbook/shrincs/). A shorter one, which also changes a bit and sees the refusal, is [examples/sign_and_verify.rs](examples/sign_and_verify.rs).

## Check a signature in a web page

![The page checks the signature of a download before it gives it to the reader.](https://bitcoin2050.org/pictures/shrincs-rs/web-page.svg)

The crate needs no operating system, so it compiles for WebAssembly as it is: `cargo build --release --target wasm32-unknown-unknown`, with `verify` behind a function of yours. The page then checks a download before it gives it to the reader. Start a project of its own for it, without `getrandom`: a page that checks draws nothing at random, and `getrandom` does not compile there without a setting of its own. It takes `crate-type = ["cdylib"]` in your `Cargo.toml`. With `lto = "fat"`, `codegen-units = 1` and `opt-level = "z"` in its release profile, the module takes 57 KB with Rust 1.100.1, 36 KB when it is `#![no_std]`, and 73 KB with none of these settings. Another compiler makes it a few kilobytes larger or smaller.

## On a small device

The crate is `no_std`. A program that only verifies takes 28 KB of code on a Cortex-M4 (`thumbv7em`), 36 KB on a Cortex-M0 (`thumbv6m`) and 46 KB on a RISC-V chip (`riscv32imc`), with Rust 1.100.1, `opt-level = "z"` and `lto = "fat"`. An older compiler can make more of it. The stack takes 12 KB. `verify` asks for no memory; the crate uses `alloc` to sign, so the program declares an allocator, even one that has nothing to give. To sign, or to read and write a key, give 256 KB of stack: the crate [writes over what it used](#what-can-go-wrong), more than many chips have. The recipe `firmware-update` of the [cookbook](https://bitcoin2050.org/cookbook/small-devices/) is a whole update, checked on the chip.

## Sign with a state: short signatures, one rule

![A counter, the state, gives each short signature a leaf of its own, used once.](https://bitcoin2050.org/pictures/shrincs-rs/with-state.svg)

A key also carries a number of short signatures, 256 in the example above. Each of them uses up a place of the key, called a leaf, for they stand at the ends of a tree whose root is the public key. **If the same leaf ever signs two messages, anyone can forge your signature.** So the signer keeps a counter, the state, and two things matter.

**Make the state once, with the key.** `StateRecord::new(&secret_key)`, right after `generate_keys`, and never again. If the state is missing one day, a file lost or erased, do not make another: it would start again at the first leaf. Sign without a state from then on, with the same context: whoever verifies sees no difference. Write that down beside the key, an empty file is enough, so that an old state put back one day is never read: the program of the cookbook does it.

**Write the state, then sign:**

```rust
use bitcoin2050_shrincs::{SecretKey, Signature, StateRecord, sign_stateful};

fn sign(
    message: &[u8],
    secret_key: &SecretKey,
    record: &mut StateRecord,
    store_durably: impl Fn(&[u8]) -> std::io::Result<()>,
) -> Result<Signature, Box<dyn std::error::Error>> {
    // 1. Take the next leaf. `record` is the 96-byte state, read from your disk:
    //    `StateRecord::from_bytes(bytes)`.
    let reservation = record.reserve(secret_key)?;
    // 2. Store the record so that it survives a crash. If that fails, do not sign.
    store_durably(&record.to_bytes())?;
    // 3. Only now, sign.
    Ok(sign_stateful(message, b"", secret_key, reservation)?)
}
```

If the power fails after step 2, you lose one short signature. Nothing worse happens.

A reservation signs once: it is neither `Clone` nor `Copy`, and `sign_stateful` takes it by value, so the compiler refuses a second signature with it. A refusal spends it too, whatever its cause: reserve the next one. In the C library, a refusal of what you gave, a context that is too long for instance, leaves it usable. [examples/stateful_signer](examples/stateful_signer/main.rs) is the complete program, with a store: a new file, flushed, renamed over the old one, then the folder flushed, and a lock against a second signer. It never makes a key or a state over what is there, and refuses a state that is a link, symbolic or hard: two links to one state would give the same leaf twice. Its tests kill the signer before the state is replaced, after it, and after signing, refuse each write in turn as a full disk does, and check that no leaf ever signs twice.

## What can go wrong

![A state put back from a backup makes a leaf sign twice, and anyone can then forge the signature.](https://bitcoin2050.org/pictures/shrincs-rs/old-state.svg)

- **An old state.** A backup put back, a disk image, a virtual machine rolled back, a key copied to a second machine: each can make a leaf sign twice. Never restore a state. When in doubt, use `sign_stateless`, which has no state. The program `sign-with-state` of the [cookbook](https://bitcoin2050.org/cookbook/shrincs/) sees a folder that was copied or put back from a backup, and makes a long signature then. Nothing sees a whole disk that goes back, from an image or a snapshot: remove the state before the next signature.
- **A state written by someone else.** The checksum of the record shows damage, not forgery: whoever can write your file can take the counter back. Protect it like the key.
- **Two signers at once.** `StateRecord::reserve` takes `&mut self`: one thread at a time. Two programs, or two threads that each read the file, need a lock that stops both, such as `File::try_lock`, as the example has.
- **A bad seed.** The 48 bytes come from the operating system's random generator. The crate draws none. The BIP also allows a seed derived from a secret key with a KDF or a PRF, when nobody without that secret can tell it from random bytes.
- **A state that is missing.** It is not a new state: see above.
- **A key from elsewhere, or a key that has changed.** Check it with `is_consistent_with(structure, Sha256Engine::fastest())` before you use it: the BIP requires it. `structure` is that of your keys, and another one is refused at once: a key says itself how long its check takes, and one bit changed in it can ask for minutes, or for hours. A signature is good for the public key that the key holds, or it is refused with `InconsistentSecretKey`: compare `secret_key.public_key()` with the public key that you gave out, and you know that it is good for that one. `StateRecord::new` makes the same check, because a key with a changed root would start again at the first leaf: it costs as much as making the key. No root depends on bytes 16 to 31 of the key, so a change there is not seen; the public key is then the same, and so is its state.
- **A computation that goes wrong**, by accident or because someone disturbs the processor. Before it gives a stateful signature, the crate verifies it, from your message to your public key: that adds less than half a percent to the time. With a `Signer`, it is 4 of the 11 µs, with `arm-sha2`. A long message is hashed a third time: 27 of the 88 µs that 65,536 bytes take. A stateless signature is computed twice, and refused if the two differ: [here is why](#why-a-signature-without-a-state-is-computed-twice). An attacker would have to make the same fault twice.
- **Copies of the secret key.** The crate zeroes its own copies, then the registers of the processor, then overwrites the stack its work used, 176 KiB: a thread that signs needs 256 KiB of stack (a Rust thread gets 2 MiB unless told otherwise). The two secret seeds of a `SecretKey` live on the heap and are zeroed when it is dropped, so moving a key copies a pointer, never the seeds. `SecretKey::write_to` gives you a copy: clear it with `wipe` when you are done, and your seed too. The copies your program makes are its own, and so is the memory that the system may write to swap or to a crash dump. A test searches the stack and the registers of the processor for the secrets after each call, on both shapes of tree, and the stacks of the threads that `parallel` opens, at six levels of optimisation, on ARM and on x86-64. A build that erases nothing must let the same search find them ([wiping-test](wiping-test/src/lib.rs)).
- **Time.** The signer is written so that its time does not depend on the secret. A trial looks for a difference between two kinds of secret, on 100,000 measurements of each function (Welch's t): it finds none in the signer, and finds the one put there on purpose. `cargo test --release --lib constant_time -- --ignored --nocapture` runs it. The compiler and the processor have the last word: a trial is an indication.

## Sizes

| | Bytes |
| --- | ---: |
| Public key | 48 |
| Secret key | 82 |
| Stateful signature | 548 to 4,615 |
| Stateless signature | 5,777 |
| State record | 96 |

An unbalanced key of depth *d* (1 to 255) has *d* + 1 stateful signatures; the first is the shortest, and each next one is about 16 bytes longer. A balanced key of depth *d* (1 to 32) has 2^*d* of them, all of one size: 725 bytes at depth 12, 789 at depth 16. Making it costs about 522 × 2^*d* SHA-256 compressions, and so does each signature unless a [`Signer`](#sign-often) keeps its trees, up to depth 16: a signature then takes microseconds at every depth. Stateless signatures are safe up to 2^40 per key, says the BIP.

The keys, the signatures and the state record are byte for byte those of the C library [bitcoin2050-shrincs](https://github.com/bitcoin-2050/shrincs), by the same author: a key made by one signs and verifies with the other.

## Recipes

Whole programs made with this crate, to run as they are and to take in your project: `cookbook play device-update` shows the first one at work, once you have [the command](https://bitcoin2050.org/cookbook/#play-one).

| You want to | Take |
| --- | --- |
| update a device | [device-update](https://bitcoin2050.org/cookbook/shrincs/device-update/) |
| make license keys | [license-keys](https://bitcoin2050.org/cookbook/shrincs/license-keys/) |
| change a key that was stolen | [safe-key](https://bitcoin2050.org/cookbook/shrincs/safe-key/) |
| sign the files that you publish | [sign-files](https://bitcoin2050.org/cookbook/shrincs/sign-files/) |
| make short signatures | [sign-with-state](https://bitcoin2050.org/cookbook/shrincs/sign-with-state/) |
| sign a whole folder | [signed-folder](https://bitcoin2050.org/cookbook/shrincs/signed-folder/) |
| keep a journal that nobody rewrites | [signed-journal](https://bitcoin2050.org/cookbook/shrincs/signed-journal/) |

It is also in [safe-backup](https://bitcoin2050.org/cookbook/together/safe-backup/), [bill-to-check](https://bitcoin2050.org/cookbook/trades/bill-to-check/), [calibration-gate](https://bitcoin2050.org/cookbook/trades/calibration-gate/), [cold-chain](https://bitcoin2050.org/cookbook/trades/cold-chain/), [custody-log](https://bitcoin2050.org/cookbook/trades/custody-log/), [deeds-register](https://bitcoin2050.org/cookbook/trades/deeds-register/) and others. [Every recipe](https://bitcoin2050.org/cookbook/all/), by trade or by a word.

## Check it yourself

One command builds the crate and checks it, in Docker, which is all it needs:

```sh
git clone https://github.com/bitcoin-2050/shrincs-rs && cd shrincs-rs
./reproduce.sh --quick
```

On two cores of a 64-bit ARM processor, it takes about twenty-five minutes, and a few more the first time, to build its image. It prints this:

```text
check                                                                        result    count                      time
tests, on the instructions of 64-bit ARM                                     passed    222 tests                  34 s
tests, the portable engine alone                                             passed    222 tests            1 min 34 s
tests, on several threads                                                    passed    222 tests                  35 s
each set of features, without a warning                                      passed    6 builds                   11 s
the examples                                                                 passed    3 leaves                    0 s
the stack that each work takes, less than what is erased                     passed    5 tests              1 min 41 s
the engine of x86-64, run by QEMU                                            passed    232 tests            2 min 57 s
the same build on an x86-64 processor without the instructions, run by QEMU  passed    232 tests           10 min 08 s
the engine of x86-64 without SHA instructions, run by QEMU                   passed    232 tests            4 min 56 s
a signature of every kind and size, judged by the BIP's reference            passed    1,571 signatures           31 s
drawn cases, valid and damaged, against the BIP's reference                  passed    300 cases                   5 s
Rust against C, answer for answer                                            passed    744 answers                13 s
the tests of this command itself                                             passed    28 tests                    1 s
each fault to plant finds the text it changes                                passed    137 faults                  0 s

14 checks in 23 min 26 s: all passed.
```

The command fails if one line fails. The compilers are at fixed versions, and once the image is built, nothing more is downloaded. The full output of each line stays in `reproduce-results`, and what each one runs is in [reproduce/checks.py](reproduce/checks.py).

- `./reproduce.sh` runs everything, in a little more than four hours on four cores of a 64-bit ARM processor, three of them for the search of secrets under QEMU: the planted faults, the fuzzers, 5,000 drawn cases and the search of secrets, at six levels of optimisation, too.
- `./reproduce.sh --only fuzzing` runs what holds this word in its name.
- `DOCKER_DEFAULT_PLATFORM=linux/amd64 ./reproduce.sh --quick` runs it on x86-64, and `linux/arm64` on ARM. Docker emulates the processor you do not have, and takes longer. It then leaves out the search of secrets under QEMU, one emulator inside the other, which would take hours: the processor you have runs it in less than one.
- `./reproduce.sh --here` does without Docker, with the tools of your machine: a warning of theirs is only shown in the output, where the image takes it for an error. It downloads the reference of the BIP first, as the image does.
- The line `Rust against C` needs the C library: `C_LIBRARY=<its folder> ./reproduce.sh --quick`.

The tests alone: as they are, without the instructions of the processor, on several threads, then what stays of a secret in memory. The last line signs a message with a state:

```sh
cargo test --release
RUSTFLAGS="--cfg bitcoin2050_shrincs_portable" cargo test --release
cargo test --release --features parallel
(cd wiping-test && cargo test --features parallel)
cargo run --example stateful_signer -- <empty folder> "a message"
```

They turn on the features for the instructions, and compare the engines that the processor can run. [tests/plant_faults.py](tests/plant_faults.py) checks the tests themselves: it plants faults in a copy, one at a time, and a test must fail for each.

To read the code, start with [src/params.rs](src/params.rs), the numbers of the BIP, then [src/verify.rs](src/verify.rs) and [src/signature.rs](src/signature.rs): what comes from someone else goes through these two. [src/state.rs](src/state.rs) holds the rule of the leaves, [src/sign.rs](src/sign.rs) both ways of signing.

## How it was checked

With `./reproduce.sh`, on 64-bit ARM and on x86-64 (emulated):

- the 124 signatures made by the reference of the BIP are accepted, and its 15 signed cases are reproduced byte for byte ([tests/data](tests/data/README.md)), on every engine;
- 52 signatures made so that one check decides alone get the verdict of the reference, on every engine, and 91 faults planted in the code one at a time, such as a root compared on 8 bytes, are all caught by the tests, and so are 19 faults in the ARM engine, 7 in the one on the SHA instructions of x86-64 and 20 in the one on AVX2: [tests/plant_faults.py](tests/plant_faults.py);
- 5,000 cases, valid and damaged in fourteen ways, and 1,571 signatures of every kind and size, judged by this crate and by the reference: no disagreement; the C library gives the same answer to 22,494 requests;
- three minutes of fuzzing each for the verifier, the keys and the state record: 1.2, 53 and 2.3 million inputs on 64-bit ARM, no report;
- sixty runs of the timing trial on 64-bit ARM, each with secrets of its own: in plain Rust and on the instructions, no alarm for the digest of a secret message, the chains of a signature, the FORS leaves, the randomizer and the leaves of a new key, and the difference put there on purpose is seen each time;
- the signer of the example is killed at three moments, again and again: before the new state replaces the old one, just after, and once it has signed. No leaf signs twice.

Fuzz it yourself: `cd fuzz && cargo +nightly fuzz run verify_engines`.

The verification is proved by machine, in Lean. In the default build, `verify` accepts exactly the signatures that BIP 363 accepts, with state and without, and never panics, whatever the key, the context, the bytes of the signature and the message, up to the 2^61 - 384 bytes that the BIP allows. The proof goes through every function it calls, SHA-256 included. It reads the crate built without the features that bring the instructions of a processor. Signing and the making of keys are tested, and the engines on instructions are tested against the proved one. The proofs are in [bitcoin2050-shrincs-proofs](https://github.com/bitcoin-2050/shrincs-proofs), with the command that replays them. They keep the SHA-256 of each file that they read, and the command takes the last commit of this crate that has these files: what has changed in them since waits for the next replay.

The tests pass on Linux and macOS on 64-bit ARM, and on Linux and Windows on x86-64, with the SHA instructions and without: the program asks the processor. On an x86-64 server that has these instructions, an AMD EPYC (Milan), one thread, each program in turn:

| | With `x86-avx2` or `x86-sha-ni` | `skimp` 0.4.0 | `shrincs` 0.2.0 |
| --- | ---: | ---: | ---: |
| Verify 548 bytes | **6.6 µs** | 12.7 µs | 17 µs |
| Verify 5,777 bytes | **42 µs** | 80 µs | 104 µs |
| Make a key of 256 signatures | **10 ms** | 21 ms | 29 ms |
| Sign with a state | **3.2 ms** | 6.6 ms | 8.9 ms |
| The same, with the tree kept | **16 µs** | 27 µs | |
| Give a signature without a state | **76 ms**, computed twice | 83 ms, once | 117 ms, once |

On an x86-64 server that does not have them, one thread, the median of three runs of each program in turn:

| | Plain Rust | With `x86-avx2` | `skimp` 0.4.0 |
| --- | ---: | ---: | ---: |
| Verify 548 bytes | 0.087 ms | **0.021 ms** | 0.079 ms |
| Verify 5,777 bytes | 0.55 ms | **0.13 ms** | 0.49 ms |
| Make a key of 256 signatures | 142 ms | **19 ms** | 131 ms |
| Sign with a state | 45 ms | **6.0 ms** | 40 ms |
| Sign without a state | 1.05 s | **0.14 s** | 0.53 s |

Rust 1.89 or later, on Linux, macOS and Windows.

## License

Copyright 2026 Mounir R'Quiba. MIT: keep the LICENSE file if you reuse this code.

To report a bug or send a change, read [CONTRIBUTING.md](CONTRIBUTING.md) first. Part of [Bitcoin 2050](https://bitcoin2050.org).
