# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
"""Makes signatures of every kind and every size, and has the reference of BIP 363 judge each one.

Usage: python3 -I tests/differential/sign_every_size.py <oracle program> <folder of shrincs.py>

The oracle program and shrincs.py (commit dfc4508) are those of compare_with_reference.py. The signatures are:
- the 256 of an unbalanced key of depth 255, the leaves taken one by one from its state record, up to the
  refusal of a 257th: they have every size a stateful signature can have;
- the first and the two last of an unbalanced key of each other depth;
- all those of a balanced key of each depth up to 8, the first and the last from 9 to 12: a deeper key takes
  minutes to make, and 2^32 leaves cannot be made at all;
- stateless ones, with and without added randomness, for empty and long messages and contexts.

Each one must have the size the BIP gives, be accepted by the library and by the reference, and be refused by
both once one of its bits has changed. No two signatures of a key may use the same leaf. It stops at the first
signature that fails, and prints how many it made of each kind.
"""

import importlib.util
import pathlib
import sys

DEEPEST_UNBALANCED = 255
DEEPEST_BALANCED_WHOLE = 8
DEEPEST_BALANCED = 12
STATELESS_BYTES = 5777
OPTIONAL_RANDOMNESS_BYTES = 16
# The parts of a stateful signature: its indicator, its randomizer, its counter and its chain values.
FIXED_STATEFUL_BYTES = 1 + 16 + 2 + 32 * 16
LEAF_INDEX_OFFSET = 17
STATELESS_LENGTHS = [(0, 0), (1, 0), (32, 0), (32, 255), (300, 1), (5000, 254)]


def load_comparison():
    path = pathlib.Path(__file__).resolve().parent / "compare_with_reference.py"
    specification = importlib.util.spec_from_file_location("compare_with_reference", path)
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    return module


comparison = load_comparison()


def leaf_index_bytes(depth):
    return (min(depth, 32) + 7) // 8


def stateful_bytes(leaf_depth):
    """The size of a signature whose leaf is `leaf_depth` levels under the root (BIP 363)."""
    return FIXED_STATEFUL_BYTES + leaf_index_bytes(leaf_depth) + 16 * leaf_depth


class Key:
    """A key made by the library, its state record, and the leaves it has used."""

    def __init__(self, oracle, engine, randomness, shape, depth):
        structure = bytes([shape, depth])
        self.secret, self.public, _compressions = oracle.expect_ok(
            "shrincs-keygen", engine, randomness.take(48).hex(), structure.hex())
        self.shape, self.depth = shape, depth
        self.used_leaves = set()

    def leaf_depth(self, counter):
        """How far under the root the leaf of a counter is: the two last of an unbalanced key are side by side."""
        if self.shape == comparison.BALANCED:
            return self.depth
        return min(counter + 1, self.depth)

    def take_leaf(self, signature):
        depth = 255 - signature[0]
        leaf = (depth, signature[LEAF_INDEX_OFFSET:LEAF_INDEX_OFFSET + leaf_index_bytes(depth)])
        if leaf in self.used_leaves:
            raise SystemExit(f"two signatures of one key use the leaf {leaf}")
        self.used_leaves.add(leaf)


class Judge:
    """Checks each signature with the library, on every engine it has, and with the reference."""

    def __init__(self, oracle, reference, randomness):
        self.oracle, self.reference, self.randomness = oracle, reference, randomness
        self.engines = comparison.engines_of(oracle)
        self.sizes = {}

    def signed_alike(self, command, *fields):
        """The signature, the same bytes whatever the engine."""
        answers = {self.oracle.expect_ok(command, engine, *fields)[0] for engine in self.engines}
        if len(answers) != 1:
            raise SystemExit(f"{command}: the engines give different signatures")
        return bytes.fromhex(answers.pop())

    def verdicts(self, case):
        """Whether each engine of the library, then the reference, accept a case."""
        fields = [comparison.hexadecimal(field) for field in
                  (case.message, case.signature, case.context, case.public_key)]
        answers = [self.oracle.ask("shrincs-verify", engine, *fields) for engine in self.engines]
        is_accepted_by_reference = self.reference.shrincs_verify(
            case.message, case.signature, case.context, case.public_key)
        return [answer[0] == "ok" for answer in answers] + [bool(is_accepted_by_reference)]

    def judge(self, case, expected_bytes):
        if len(case.signature) != expected_bytes:
            raise SystemExit(f"{case.kind}: {len(case.signature)} bytes instead of {expected_bytes}")
        if not all(self.verdicts(case)):
            raise SystemExit(f"{case.kind}: a signature of {expected_bytes} bytes is refused")
        changed = case._replace(signature=comparison.flip_bit(self.randomness, case.signature))
        if any(self.verdicts(changed)):
            raise SystemExit(f"{case.kind}: a changed signature of {expected_bytes} bytes is accepted")
        self.sizes.setdefault(case.kind, []).append(expected_bytes)

    def sign_with_leaf(self, kind, key, counter):
        message, context = self.randomness.take(32), b""
        signature = self.signed_alike("shrincs-sign-stateful", message.hex(), comparison.hexadecimal(context),
                                      key.secret, str(counter), key.public)
        key.take_leaf(signature)
        case = comparison.Case(kind, message, context, bytes.fromhex(key.public), signature)
        self.judge(case, stateful_bytes(key.leaf_depth(counter)))


def sign_until_the_record_refuses(judge, key):
    """Takes every leaf of the key from its state record, as a signer does."""
    record = judge.oracle.expect_ok("shrincs-state-create", judge.engines[-1], key.secret)[0]
    budget = key.depth + 1
    for expected_counter in range(budget):
        record, counter = judge.oracle.expect_ok("shrincs-state-reserve", record, key.secret)
        if int(counter) != expected_counter:
            raise SystemExit(f"the record gave the leaf {counter} instead of {expected_counter}")
        judge.sign_with_leaf(f"with a state, unbalanced, depth {key.depth}", key, expected_counter)
    refusal = judge.oracle.ask("shrincs-state-reserve", record, key.secret)
    if refusal != ["error", "state-exhausted", f"budget={budget}"]:
        raise SystemExit(f"a record without a leaf left answered {' '.join(refusal)}")


def sign_at_every_depth(judge, make_key):
    sign_until_the_record_refuses(judge, make_key(comparison.UNBALANCED, DEEPEST_UNBALANCED))
    for depth in range(1, DEEPEST_UNBALANCED):
        key = make_key(comparison.UNBALANCED, depth)
        for counter in sorted({0, depth - 1, depth}):
            judge.sign_with_leaf(f"with a state, unbalanced, depths 1 to {DEEPEST_UNBALANCED - 1}", key, counter)
    for depth in range(1, DEEPEST_BALANCED + 1):
        key = make_key(comparison.BALANCED, depth)
        budget = 2 ** depth
        counters = range(budget) if depth <= DEEPEST_BALANCED_WHOLE else (0, budget - 1)
        for counter in counters:
            judge.sign_with_leaf(f"with a state, balanced, depths 1 to {DEEPEST_BALANCED}", key, counter)


def sign_without_state(judge, make_key):
    for shape, depth in ((comparison.UNBALANCED, 1), (comparison.UNBALANCED, 255), (comparison.BALANCED, 4)):
        key = make_key(shape, depth)
        for message_length, context_length in STATELESS_LENGTHS:
            for randomness in ("-", judge.randomness.take(OPTIONAL_RANDOMNESS_BYTES).hex()):
                message = judge.randomness.take(message_length)
                context = judge.randomness.take(context_length)
                signature = judge.signed_alike("shrincs-sign-stateless", comparison.hexadecimal(message),
                                               comparison.hexadecimal(context), key.secret, randomness)
                case = comparison.Case("without state", message, context, bytes.fromhex(key.public), signature)
                judge.judge(case, STATELESS_BYTES)


def print_summary(judge):
    every_size = set()
    print(f"{'kind':<46}{'signatures':>10}{'sizes':>8}  bytes")
    for kind, sizes in judge.sizes.items():
        every_size.update(sizes)
        print(f"{kind:<46}{len(sizes):>10}{len(set(sizes)):>8}  {min(sizes)} to {max(sizes)}")
    total = sum(map(len, judge.sizes.values()))
    print(f"{total} signatures of {len(every_size)} sizes accepted by the library ({', '.join(judge.engines)}) and by "
          f"the reference, and refused by both with one bit changed")


def main():
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    oracle, reference = comparison.Oracle(sys.argv[1]), comparison.load_reference(sys.argv[2])
    randomness = comparison.SeededBytes("every size")
    judge = Judge(oracle, reference, randomness)

    def make_key(shape, depth):
        return Key(oracle, judge.engines[-1], randomness, shape, depth)

    sign_at_every_depth(judge, make_key)
    sign_without_state(judge, make_key)
    print_summary(judge)


if __name__ == "__main__":
    main()
