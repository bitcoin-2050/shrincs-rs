# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
"""Compares the library with the reference implementation of BIP 363, case by case.

Usage: python3 -I tests/differential/compare_with_reference.py <oracle program> <folder of shrincs.py>
                                                               <number of cases> <seed>

The oracle program is the library behind a line protocol. In C it is built with
-DBITCOIN2050_SHRINCS_BUILD_DIFFERENTIAL=ON; in Rust it is examples/differential_oracle. shrincs.py is the file
impl/shrincs.py of https://github.com/SHRINCS/shrincs-bip at commit dfc4508; it is loaded from its folder
and called through its three public functions only.

Two comparisons:
- keys and signatures: the same seed, counter and message must give the same bytes;
- verdicts: valid signatures, and signatures, messages, contexts and keys changed in fourteen ways, must
  be accepted by both or refused by both.
The first disagreement of each kind is printed with its case, and the program ends with an error.
"""

import collections
import hashlib
import importlib.util
import pathlib
import shlex
import subprocess
import sys

REFERENCE_SHA256 = "ce6c9188bf1dd2fd936decb1246c77a4548afecea51758f30126c6ed7596bead"
UNBALANCED, BALANCED = 0, 1
# Trees the reference, which is slow, can still build.
STRUCTURES = [(UNBALANCED, 1), (UNBALANCED, 7), (UNBALANCED, 255), (BALANCED, 1), (BALANCED, 4)]
MESSAGE_LENGTHS = [0, 1, 32, 33, 55, 56, 64, 119, 300]
CONTEXT_LENGTHS = [0, 0, 1, 2, 31, 200, 254, 255]
CHANGES_PER_SIGNATURE = 9
# Plain code, and the instructions of the two processors that have some for SHA-256.
ENGINES = ("portable", "arm", "x86", "avx2")
HASH_BYTES = 16
STATELESS_INDICATOR = 255
# Bytes of a WOTS+C signature: the counter, then 32 chain values.
WOTS_C_SIGNATURE_BYTES = 2 + 32 * HASH_BYTES


def load_reference(folder):
    path = pathlib.Path(folder) / "shrincs.py"
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if digest != REFERENCE_SHA256:
        raise SystemExit(f"{path} has SHA-256 {digest}, expected {REFERENCE_SHA256}")
    specification = importlib.util.spec_from_file_location("bip363_reference", path)
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    return module


class SeededBytes:
    """Repeatable bytes: SHA-256 of the seed and a counter. For test cases only, never for keys."""

    def __init__(self, seed):
        self.seed, self.counter = seed.encode(), 0

    def take(self, length):
        output = b""
        while len(output) < length:
            output += hashlib.sha256(self.seed + self.counter.to_bytes(8, "big")).digest()
            self.counter += 1
        return output[:length]

    def below(self, bound):
        return int.from_bytes(self.take(8), "big") % bound

    def pick(self, choices):
        return choices[self.below(len(choices))]


class Oracle:
    """The library, behind its line protocol. The program may be a command: an emulator, then the program."""

    def __init__(self, program):
        self.process = subprocess.Popen(shlex.split(str(program)), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        text=True)

    def ask(self, *fields):
        self.process.stdin.write(" ".join(fields) + "\n")
        self.process.stdin.flush()
        answer = self.process.stdout.readline().split()
        if not answer:
            raise SystemExit("the oracle program stopped")
        return answer

    def expect_ok(self, *fields):
        answer = self.ask(*fields)
        if answer[0] != "ok":
            raise SystemExit(f"{fields[0]} was refused: {' '.join(answer)}")
        return answer[1:]


def engines_of(oracle):
    """The engines a program has on this processor, the portable one first."""
    return [engine for engine in ENGINES
            if oracle.ask("shrincs-verify", engine, "-", "-", "-", "-") != ["error", "engine-unavailable"]]


def hexadecimal(data):
    return data.hex() if data else "-"


Case = collections.namedtuple("Case", "kind message context public_key signature")


class SignatureMaker:
    """Keys and signatures by the library, each compared with those of the reference on request."""

    def __init__(self, oracle, reference, randomness):
        self.oracle, self.reference, self.randomness = oracle, reference, randomness
        self.keys = [self.make_key(structure) for structure in STRUCTURES]

    def make_key(self, structure):
        seed, structure_bytes = self.randomness.take(48), bytes(structure)
        secret_key, public_key, _compressions = self.oracle.expect_ok(
            "shrincs-keygen", "portable", seed.hex(), structure_bytes.hex())
        secret_key, public_key = bytes.fromhex(secret_key), bytes.fromhex(public_key)
        if (secret_key, public_key) != tuple(self.reference.shrincs_keygen(seed, structure_bytes)):
            raise SystemExit(f"the keys differ for the seed {seed.hex()} and the structure {structure}")
        shape, depth = structure
        budget = depth + 1 if shape == UNBALANCED else 2 ** depth
        return secret_key, public_key, budget

    def signature(self, is_compared):
        secret_key, public_key, budget = self.randomness.pick(self.keys)
        message = self.randomness.take(self.randomness.pick(MESSAGE_LENGTHS))
        context = self.randomness.take(self.randomness.pick(CONTEXT_LENGTHS))
        is_stateful = self.randomness.below(4) != 0
        counter = self.randomness.below(budget) if is_stateful else None
        fields = [hexadecimal(message), hexadecimal(context), secret_key.hex()]
        if is_stateful:
            answer = self.oracle.expect_ok("shrincs-sign-stateful", "portable", *fields, str(counter), public_key.hex())
        else:
            answer = self.oracle.expect_ok("shrincs-sign-stateless", "portable", *fields, "-")
        signature = bytes.fromhex(answer[0])
        if is_compared and signature != self.reference.shrincs_sign(message, context, secret_key, counter, None):
            raise SystemExit(f"the signatures differ: {' '.join(fields)} counter {counter}")
        return Case("valid-stateful" if is_stateful else "valid-stateless", message, context, public_key, signature)


def flip_bit(randomness, data):
    if not data:
        return b"\x01"
    position = randomness.below(8 * len(data))
    changed = bytearray(data)
    changed[position // 8] ^= 1 << (position % 8)
    return bytes(changed)


def overwrite(randomness, data, offset, length):
    return data[:offset] + randomness.take(length) + data[offset + length:]


def change_wots_counter(randomness, signature):
    if signature[0] == STATELESS_INDICATOR:
        return overwrite(randomness, signature, 1, 2)
    depth = 255 - signature[0]
    return overwrite(randomness, signature, len(signature) - HASH_BYTES * depth - WOTS_C_SIGNATURE_BYTES, 2)


def swap_last_nodes(signature):
    return signature[:-2 * HASH_BYTES] + signature[-HASH_BYTES:] + signature[-2 * HASH_BYTES:-HASH_BYTES]


CHANGES = {
    "flip-signature-bit": lambda r, c: c._replace(signature=flip_bit(r, c.signature)),
    "flip-message-bit": lambda r, c: c._replace(message=flip_bit(r, c.message)),
    "flip-context-bit": lambda r, c: c._replace(context=flip_bit(r, c.context)),
    "grow-context": lambda r, c: c._replace(context=c.context + b"\x00"),
    "flip-public-key-bit": lambda r, c: c._replace(public_key=flip_bit(r, c.public_key)),
    "resize-public-key": lambda r, c: c._replace(public_key=(c.public_key + b"\x00")[:r.pick([0, 47, 49])]),
    "truncate-signature": lambda r, c: c._replace(signature=c.signature[:-r.pick([1, 15, 16, 17, 32])]),
    "extend-signature": lambda r, c: c._replace(signature=c.signature + r.take(r.pick([1, 15, 16, 17, 32]))),
    "random-indicator": lambda r, c: c._replace(signature=r.take(1) + c.signature[1:]),
    "neighbour-indicator": lambda r, c: c._replace(
        signature=bytes([(c.signature[0] + r.pick([1, 255])) % 256]) + c.signature[1:]),
    "random-leaf-index": lambda r, c: c._replace(signature=overwrite(r, c.signature, 17, 4)),
    "random-wots-counter": lambda r, c: c._replace(signature=change_wots_counter(r, c.signature)),
    "swap-path-nodes": lambda r, c: c._replace(signature=swap_last_nodes(c.signature)),
    "random-signature": lambda r, c: c._replace(signature=r.take(len(c.signature))),
}


def cases(maker, randomness, count):
    produced = 0
    while produced < count:
        # Signing with the reference takes seconds: one signature in sixteen is compared byte for byte.
        base = maker.signature(is_compared=randomness.below(16) == 0)
        yield base
        for _ in range(CHANGES_PER_SIGNATURE):
            kind = randomness.pick(list(CHANGES))
            yield CHANGES[kind](randomness, base)._replace(kind=kind)
        produced += 1 + CHANGES_PER_SIGNATURE


def has_same_verdict(oracle, reference, case):
    answer = oracle.ask("shrincs-verify", "portable", *(
        hexadecimal(field) for field in (case.message, case.signature, case.context, case.public_key)))
    is_accepted_by_reference = bool(
        reference.shrincs_verify(case.message, case.signature, case.context, case.public_key))
    return (answer[0] == "ok") == is_accepted_by_reference, is_accepted_by_reference


def main():
    if len(sys.argv) != 5:
        raise SystemExit(__doc__)
    program, reference_folder, count, seed = sys.argv[1:]
    oracle, reference = Oracle(program), load_reference(reference_folder)
    randomness = SeededBytes(seed)
    maker = SignatureMaker(oracle, reference, randomness)
    tally = collections.defaultdict(lambda: [0, 0, 0])
    for case in cases(maker, randomness, int(count)):
        is_same, is_accepted = has_same_verdict(oracle, reference, case)
        if not is_same and tally[case.kind][2] == 0:
            print("disagreement:", case.kind, *(hexadecimal(field) for field in case[1:]))
        tally[case.kind][2 if not is_same else 1 - int(is_accepted)] += 1
    print("kind\taccepted by both\trefused by both\tdisagreements")
    for kind, columns in sorted(tally.items()):
        print(kind, *columns, sep="\t")
    disagreements = sum(columns[2] for columns in tally.values())
    print(f"{sum(map(sum, tally.values()))} cases, {disagreements} disagreements")
    sys.exit(1 if disagreements else 0)


if __name__ == "__main__":
    main()
