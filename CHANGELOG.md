# Changelog

Versions follow [semantic versioning](https://semver.org). A new version of BIP 363 that changes a key or a signature is a new major version here.

## 1.0.1

The same functions, keys and signatures. The loops of the three engines on the instructions of a processor (`arm-sha2`, `x86-sha-ni`, `x86-avx2`) are written again, in a form that the tools of our machine-checked proofs can read, and so are those of the portable code for several hashes at once.

## 1.0.0

First version. The post-quantum signatures of BIP 363, version 0.2.0 (SHRINCS/shrincs-bip@dfc4508), whole: keys, both kinds of signatures, and their verification.

- Make a key from 48 random bytes, for every tree that the BIP allows: `generate_keys`, `FxmssStructure`, `TreeShape`.
- Know how many short signatures a tree gives, `signature_budget`, and which leaf makes each one, `leaf_for_counter`.
- Read and write a secret key of 82 bytes: `SecretKey::from_bytes`, `to_bytes`, and `write_to`, that leaves no other copy.
- Check a key that comes from elsewhere against its own seed: `is_consistent`, and `is_consistent_with` for the structure that yours have.
- Sign with a state, the shortest signatures, each verified before it is given: `sign_stateful`.
- Keep the state in a record of 96 bytes that shows damage: `StateRecord`.
- Reserve a new place of the key before each of these signatures: `StateRecord::reserve`. An old copy of the record would give the same place twice.
- Sign without a state, the same bytes each time or with 16 random ones; it is computed twice, and refused if the two differ: `sign_stateless`.
- Sign often with one key, whose trees stay in memory: `Signer`.
- Verify both kinds with one function, `verify`, which says the kind and what the check cost: `Verified`, `SignatureKind`.
- Read and write a public key of 48 bytes: `PublicKey`.
- Know why a key, a state or a signature is refused, and say it in words: `VerifyError`, `SignError`, `StateError`, `KeyError`, `explanation`.
- Wipe secret bytes of yours with `wipe`. The crate wipes its own, from the memory and from the stack.
- Use the SHA-2 instructions of 64-bit ARM processors, with the feature `arm-sha2`, off by default.
- Use the SHA instructions of x86-64 processors, with the feature `x86-sha-ni`, or AVX2 on those that lack them, with `x86-avx2`, both off by default.
- Let the processor choose, `Sha256Engine::fastest`, or keep plain Rust, `Sha256Engine::portable`; each call has a form that takes the engine.
- Make keys and signatures on every thread of the processor, with the feature `parallel`, off by default.
- Count the SHA-256 compressions that a key takes: `generate_keys_counting`. The sizes and the numbers of the BIP are in `params`.
- Runs without an operating system. No dependency, and no `unsafe` code in the default build.
- Rust 1.89 or later, on Linux, macOS and Windows.
