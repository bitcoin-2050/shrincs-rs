# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
"""Compares two programs that speak the protocol of the oracle, on drawn requests, answer for answer.

Usage: python3 -I tests/differential/compare_programs.py <first program> <second program> <number of rounds>
                                                         <any word as a seed>

Unlike compare_with_reference.py it knows no right answer, so it is fast. Each round makes a key and a
signature, then changes the signature, its message, its context and its public key in fourteen ways, and
damages the secret key and the state record. Both programs must give the same text to each request, on every
engine they have: the same bytes, the same refusals with their values, the same number of compressions. It
stops at the first difference.
"""

import importlib.util
import pathlib
import sys

# Trees made in a few milliseconds. The deepest of the unbalanced ones has a signature of every size.
UNBALANCED_DEPTHS = [1, 2, 7, 31, 32, 33, 254, 255]
BALANCED_DEPTHS = [1, 2, 5, 8]
# What the BIP refuses: an unknown shape, a depth of zero, a balanced tree that is too deep.
REFUSED_STRUCTURES = [bytes([2, 5]), bytes([255, 1]), bytes([0, 0]), bytes([1, 0]), bytes([1, 33]), bytes([1, 255])]
OPTIONAL_RANDOMNESS_BYTES = 16
RECORD_BYTES = 96
# Signing without a state is slow: one round in this many.
ROUNDS_FOR_ONE_STATELESS = 8


def load_comparison():
    path = pathlib.Path(__file__).resolve().parent / "compare_with_reference.py"
    specification = importlib.util.spec_from_file_location("compare_with_reference", path)
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    return module


comparison = load_comparison()
hexadecimal = comparison.hexadecimal


class Pair:
    """Two programs that get the same requests."""

    def __init__(self, paths):
        oracles = [(path, comparison.Oracle(path)) for path in paths]
        self.programs = [(path, engine, oracle) for path, oracle in oracles for engine in comparison.engines_of(oracle)]
        self.answers, self.refusals = 0, 0

    def engines(self):
        return ", ".join(f"{pathlib.Path(path).name} ({engine})" for path, engine, _oracle in self.programs)

    def ask(self, command, *fields, has_engine=True):
        """The answer of both programs, the same on every engine."""
        answers = [oracle.ask(command, *([engine] if has_engine else []), *fields)
                   for _path, engine, oracle in self.programs]
        for (path, engine, _oracle), answer in zip(self.programs, answers):
            if answer != answers[0]:
                raise SystemExit(f"DIFFERENCE\n  request: {command} {' '.join(fields)}\n"
                                 f"  {self.programs[0][0]} ({self.programs[0][1]}): {' '.join(answers[0])}\n"
                                 f"  {path} ({engine}): {' '.join(answer)}")
        self.answers += 1
        self.refusals += answers[0][0] == "error"
        return answers[0]


def draw_structure(randomness):
    shape = randomness.pick([comparison.UNBALANCED, comparison.BALANCED])
    depths = UNBALANCED_DEPTHS if shape == comparison.UNBALANCED else BALANCED_DEPTHS
    depth = randomness.pick(depths)
    budget = depth + 1 if shape == comparison.UNBALANCED else 2 ** depth
    return bytes([shape, depth]), budget


def compare_keys(pair, randomness, secret_key):
    """A key as it is, then damaged in one bit, too short and too long."""
    for key in (secret_key, comparison.flip_bit(randomness, secret_key), secret_key[:-1], secret_key + b"\0"):
        pair.ask("shrincs-public-key", hexadecimal(key), has_engine=False)
        pair.ask("shrincs-secret-key-consistent", hexadecimal(key))
        pair.ask("shrincs-state-create", hexadecimal(key))


def compare_records(pair, randomness, secret_key, other_key):
    """A record moved forward, damaged in one bit, given to another key, and bytes that are no record."""
    record = pair.ask("shrincs-state-create", hexadecimal(secret_key))[1]
    for _leaf in range(1 + randomness.below(4)):
        answer = pair.ask("shrincs-state-reserve", record, hexadecimal(secret_key), has_engine=False)
        if answer[0] != "ok":
            break
        record = answer[1]
    damaged = comparison.flip_bit(randomness, bytes.fromhex(record)).hex()
    for damaged_record, key in ((damaged, secret_key), (record, other_key),
                                (randomness.take(RECORD_BYTES).hex(), secret_key)):
        pair.ask("shrincs-state-reserve", damaged_record, hexadecimal(key), has_engine=False)


def make_signature(pair, randomness, secret_key, public_key, budget, is_stateless):
    message = randomness.take(randomness.pick(comparison.MESSAGE_LENGTHS))
    context = randomness.take(randomness.pick(comparison.CONTEXT_LENGTHS))
    fields = [hexadecimal(message), hexadecimal(context), secret_key.hex()]
    if is_stateless:
        additional = randomness.pick(["-", randomness.take(OPTIONAL_RANDOMNESS_BYTES).hex()])
        answer = pair.ask("shrincs-sign-stateless", *fields, additional)
    else:
        answer = pair.ask("shrincs-sign-stateful", *fields, str(randomness.below(budget)), public_key.hex())
    if answer[0] != "ok":
        raise SystemExit(f"both programs refuse to sign: {' '.join(answer)}")
    return comparison.Case("valid", message, context, public_key, bytes.fromhex(answer[1]))


def compare_verdicts(pair, randomness, case):
    cases = [case] + [change(randomness, case) for change in comparison.CHANGES.values()]
    for number, tried in enumerate(cases):
        answer = pair.ask("shrincs-verify", *(
            hexadecimal(field) for field in (tried.message, tried.signature, tried.context, tried.public_key)))
        if number == 0 and answer[0] != "ok":
            raise SystemExit(f"both programs refuse their own signature: {' '.join(answer)}")


def compare_round(pair, randomness, number, previous_key):
    structure, budget = draw_structure(randomness)
    _ok, secret_key, public_key, _compressions = pair.ask(
        "shrincs-keygen", randomness.take(48).hex(), structure.hex())
    secret_key, public_key = bytes.fromhex(secret_key), bytes.fromhex(public_key)
    pair.ask("shrincs-keygen", randomness.take(48).hex(), randomness.pick(REFUSED_STRUCTURES).hex())
    compare_keys(pair, randomness, secret_key)
    compare_records(pair, randomness, secret_key, previous_key or secret_key)
    is_stateless = number % ROUNDS_FOR_ONE_STATELESS == 0
    case = make_signature(pair, randomness, secret_key, public_key, budget, is_stateless)
    compare_verdicts(pair, randomness, case)
    # A context one byte too long is refused before anything is signed.
    pair.ask("shrincs-sign-stateless", "-", randomness.take(256).hex(), secret_key.hex(), "-")
    return secret_key


def main():
    if len(sys.argv) != 5:
        raise SystemExit(__doc__)
    first, second, count, seed = sys.argv[1:]
    pair, randomness = Pair([first, second]), comparison.SeededBytes(seed)
    print(f"compared: {pair.engines()}", flush=True)
    previous_key = b""
    for number in range(int(count)):
        previous_key = compare_round(pair, randomness, number, previous_key)
    print(f"{pair.answers} answers, {pair.refusals} of them refusals, no difference")


if __name__ == "__main__":
    main()
