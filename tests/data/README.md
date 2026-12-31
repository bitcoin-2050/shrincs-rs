# Where these vectors come from

They were made with the reference implementation of BIP 363, `impl/shrincs.py`, version 0.2.0, at commit `dfc4508` of [SHRINCS/shrincs-bip](https://github.com/SHRINCS/shrincs-bip). Its SHA-256 is `ce6c9188bf1dd2fd936decb1246c77a4548afecea51758f30126c6ed7596bead`. None of its code is here. It is under CC0-1.0 or MIT, at your option.

| File | Lines | Fields of a line |
| --- | ---: | --- |
| `reference-0e04c857.txt` | 124 | label, 1 when the reference accepts it, message, context, public key, signature |
| `signing-0e04c857.txt` | 15 | seed, structure, counter, optional randomness, message, context, secret key, public key, signature |
| `isolating-dfc4508.txt` | 52 | label, verdict, message, context, public key, signature |

The first two were first written with an earlier commit, `0e04c857` of [SHRINCS/bips](https://github.com/SHRINCS/bips); `dfc4508` gives the same bytes and the same verdicts. The third holds signatures in which one check of the verifier decides alone: a root that differs in its last byte, a digit sum of 241, a leaf index out of range under a key made for it. The reference accepts or refuses each of them as the file says; the reason of a refusal is ours.

Bytes are hexadecimal, `-` is an empty field. The messages, contexts and seeds are drawn from fixed seeds, so the reference gives the same files again. `tests/differential/check_vectors.py` does it, and says what differs. The [C library](https://github.com/bitcoin-2050/shrincs) has the same files.

These files are never edited to make a test pass. New ones get a new name, with their commit.
