# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
"""Writes tests/data/isolating-dfc4508.txt: signatures in which one check of the verifier decides alone.

Usage: python3 -I tests/differential/make_isolating_vectors.py <folder of shrincs.py> <output file>

A signature changed at random fails several checks at once, so it shows nothing about any of them. Here
everything is right but one thing: a root that differs in its last byte, a digit sum of 241 with chains
that reach their ends, a leaf index out of range under a key made for it. Some are valid signatures that a
wrong verifier would refuse: a counter above 255, a leaf index of 32 bits, a public key with a root of
zeros.

shrincs.py is the file impl/shrincs.py of https://github.com/SHRINCS/shrincs-bip at commit dfc4508. Its hash
functions make the signatures, and its verifier must give every verdict written here; the reason of a
refusal is ours. The seeds are the labels, so the file is the same every time. It takes a few minutes.
"""

import collections
import hashlib
import importlib.util
import pathlib
import sys

REFERENCE_SHA256 = "ce6c9188bf1dd2fd936decb1246c77a4548afecea51758f30126c6ed7596bead"
HASH_BYTES = 16
FXMSS_HEIGHT = 255
UNBALANCED_DEPTH_1 = bytes([0, 1])
CONSTANT_SUM = 240
COUNTER_COUNT = 2 ** 16
ZERO_ROOT = bytes(HASH_BYTES)
# One byte writes the length of a context: 256 is written 0.
WRAPPING_CONTEXT_BYTES = 256

Vector = collections.namedtuple("Vector", "label verdict message context public_key signature")
Roots = collections.namedtuple("Roots", "stateless stateful")
Leaf = collections.namedtuple("Leaf", "depth index")


def load_reference(folder):
    path = pathlib.Path(folder) / "shrincs.py"
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if digest != REFERENCE_SHA256:
        raise SystemExit(f"{path} has SHA-256 {digest}, expected {REFERENCE_SHA256}")
    specification = importlib.util.spec_from_file_location("bip363_reference", path)
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    return module


def bytes_from(label, length):
    """Repeatable bytes for test keys, never for a real one."""
    return hashlib.shake_256(label.encode()).digest(length)


def with_byte_changed(root, position):
    changed = bytearray(root)
    changed[position] ^= 0x01
    return bytes(changed)


def with_both_halves_changed(root):
    """The same change in both halves: the exclusive or of the halves does not move."""
    return with_byte_changed(with_byte_changed(root, 3), 11)


def with_last_byte_changed(root):
    return with_byte_changed(root, HASH_BYTES - 1)


class StatefulMaker:
    """Stateful signatures of a key made for one leaf: its authentication path is random bytes, and its
    root is where they lead."""

    def __init__(self, reference, label, leaf):
        self.reference, self.leaf = reference, leaf
        self.height = FXMSS_HEIGHT - leaf.depth
        seeds = bytes_from(label + " seeds", 3 * HASH_BYTES)
        self.secret_seed, self.message_seed, self.public_seed = (
            seeds[:16], seeds[16:32], seeds[32:])
        self.path = [bytes_from(f"{label} node {level}", HASH_BYTES) for level in range(leaf.depth)]
        self.other_root = bytes_from(label + " other root", HASH_BYTES)
        self.true_root = self.climb()

    def climb(self):
        node = self.reference.wots_c_pubkey_gen(
            self.secret_seed, self.public_seed, self.height, self.leaf.index, *UNBALANCED_DEPTH_1)
        for level, sibling in enumerate(self.path):
            ancestor = self.leaf.index >> level
            parent = self.reference.FxmssTree(self.height + level + 1, ancestor >> 1)
            children = node + sibling if ancestor % 2 == 0 else sibling + node
            node = self.reference.H(self.public_seed, parent, children)
        return node

    def digest_and_randomizer(self, message, context, roots):
        bound = bytes([0, len(context) % 256]) + context + roots.stateless + message
        randomizer = self.reference.PRF_msg_sf(
            self.message_seed, self.public_seed, self.height, self.leaf.index, bound)
        digest = self.reference.H_msg_sf(
            randomizer, self.public_seed, roots.stateful, self.height, self.leaf.index, bound)
        return digest, randomizer

    def digits(self, digest, counter):
        address = self.reference.WotsCGrind(self.height, self.leaf.index)
        grind_hash = self.reference.H_grind(self.public_seed, address, digest, counter)
        return self.reference.base_2b(grind_hash, 4, 32)

    def counters_reaching(self, digest, digit_sum):
        return (counter for counter in range(COUNTER_COUNT) if sum(self.digits(digest, counter)) == digit_sum)

    def chain_values(self, digits):
        values = b""
        for chain, digit in enumerate(digits):
            address = self.reference.WotsCPrf(self.height, self.leaf.index, *UNBALANCED_DEPTH_1, chain)
            start = self.reference.PRF(self.public_seed, self.secret_seed, address)
            values += self.reference.wots_c_chain_iter(
                start, 0, digit, self.public_seed, self.height, self.leaf.index, chain)
        return values

    def signature(self, digest, randomizer, counter):
        index_bytes = (min(self.leaf.depth, 32) + 7) // 8
        return (bytes([self.height]) + randomizer + self.leaf.index.to_bytes(index_bytes, "big")
                + counter.to_bytes(2, "big") + self.chain_values(self.digits(digest, counter))
                + b"".join(self.path))

    def public_key(self, roots):
        return self.public_seed + roots.stateless + roots.stateful


def stateful_vector(reference, label, verdict, leaf=Leaf(1, 1), roots=None, digit_sum=CONSTANT_SUM,
                    context=b"", rank=0):
    """`roots` gives the roots of the public key from those of the maker; `rank` skips that many valid
    counters."""
    maker = StatefulMaker(reference, label, leaf)
    message = bytes_from(label + " message", 32)
    claimed = roots(maker) if roots else Roots(maker.other_root, maker.true_root)
    digest, randomizer = maker.digest_and_randomizer(message, context, claimed)
    counters = maker.counters_reaching(digest, digit_sum)
    for _ in range(rank):
        next(counters)
    signature = maker.signature(digest, randomizer, next(counters))
    return Vector(label, verdict, message, context, maker.public_key(claimed), signature)


def vector_with_a_least_counter_above_255(reference, label):
    """The smallest valid counter needs two bytes, and its low byte alone is refused."""
    maker = StatefulMaker(reference, label, Leaf(1, 1))
    roots = Roots(maker.other_root, maker.true_root)
    for attempt in range(COUNTER_COUNT):
        message = bytes_from(f"{label} message {attempt}", 32)
        digest, randomizer = maker.digest_and_randomizer(message, b"", roots)
        counter = next(maker.counters_reaching(digest, CONSTANT_SUM))
        if counter > 255:
            signature = maker.signature(digest, randomizer, counter)
            return Vector(label, "accepted", message, b"", maker.public_key(roots), signature)
    raise SystemExit(f"{label}: no message found")


def label_with_an_early_zero(label, root_of):
    """A label whose root has a zero byte before its last one, where a string would end."""
    for attempt in range(1000):
        candidate = f"{label}-{attempt}"
        if 0 in root_of(candidate)[:HASH_BYTES - 1]:
            return candidate
    raise SystemExit(f"{label}: no root with a zero byte")


def stateful_vectors(reference):
    def make(label, verdict, **options):
        return stateful_vector(reference, "stateful-" + label, verdict, **options)

    def changed(change):
        return lambda maker: Roots(maker.other_root, change(maker.true_root))

    vectors = [make("valid", "accepted")]
    vectors += [make(f"root-differs-at-byte-{position}", "stateful-root",
                     roots=changed(lambda root, position=position: with_byte_changed(root, position)))
                for position in range(HASH_BYTES)]
    string_label = label_with_an_early_zero(
        "root-differs-after-a-zero-byte",
        lambda candidate: StatefulMaker(reference, "stateful-" + candidate, Leaf(1, 1)).true_root)
    vectors += [
        make(string_label, "stateful-root", roots=changed(with_last_byte_changed)),
        make("root-differs-in-both-halves", "stateful-root", roots=changed(with_both_halves_changed)),
        make("climb-gives-the-other-root", "stateful-root",
             roots=lambda maker: Roots(maker.true_root, maker.other_root)),
        make("zero-stateful-root-valid-climb", "stateful-root",
             roots=lambda maker: Roots(maker.other_root, ZERO_ROOT)),
        make("zero-stateful-root-digit-sum-241", "counter", digit_sum=241,
             roots=lambda maker: Roots(maker.other_root, ZERO_ROOT)),
        make("zero-stateful-root-index-out-of-range", "index-range", leaf=Leaf(1, 2),
             roots=lambda maker: Roots(maker.other_root, ZERO_ROOT)),
        make("zero-stateless-root", "accepted", roots=lambda maker: Roots(ZERO_ROOT, maker.true_root)),
        make("digit-sum-239", "counter", digit_sum=239),
        make("digit-sum-241", "counter", digit_sum=241),
        make("counter-not-the-smallest", "accepted", rank=1),
        vector_with_a_least_counter_above_255(reference, "stateful-counter-above-255"),
        make("context-of-256-bytes", "context", context=bytes(WRAPPING_CONTEXT_BYTES)),
        make("context-of-255-bytes", "accepted", context=bytes(WRAPPING_CONTEXT_BYTES - 1)),
    ]
    out_of_range = [Leaf(1, 2), Leaf(7, 2 ** 7), Leaf(9, 2 ** 9), Leaf(31, 2 ** 31)]
    vectors += [make(f"depth-{leaf.depth}-index-out-of-range", "index-range", leaf=leaf) for leaf in out_of_range]
    in_range = [Leaf(8, 2 ** 8 - 1), Leaf(9, 2 ** 9 - 1), Leaf(31, 2 ** 31 - 1), Leaf(32, 2 ** 32 - 1),
                Leaf(33, 2 ** 32 - 1), Leaf(40, 2), Leaf(255, 2 ** 32 - 1)]
    vectors += [make(f"depth-{leaf.depth}-index-{leaf.index}", "accepted", leaf=leaf) for leaf in in_range]
    longer = make("trailing-byte", "length")
    vectors.append(longer._replace(signature=longer.signature + b"\0"))
    return vectors


class StatelessMaker:
    """Stateless signatures of a key whose roots can be replaced."""

    def __init__(self, reference, label):
        self.reference, self.label = reference, label
        seed = bytes_from(label + " seeds", 3 * HASH_BYTES)
        self.secret_key, public_key = reference.shrincs_keygen(seed, UNBALANCED_DEPTH_1)
        self.public_seed, self.true_root = public_key[:16], public_key[16:32]
        self.stateful_root = public_key[32:]
        self.other_root = bytes_from(label + " other root", HASH_BYTES)

    def vector(self, name, verdict, roots, context=b""):
        message = bytes_from(name + " message", 32)
        # A context of 256 bytes, its length written 0, is an empty context before a longer message.
        is_wrapping = len(context) == WRAPPING_CONTEXT_BYTES
        bound_message = (context if is_wrapping else b"") + roots.stateful + message
        signature = self.reference.slh_dsa_sign(
            bound_message, b"" if is_wrapping else context, self.secret_key[:16], self.secret_key[16:32],
            self.public_seed, roots.stateless, None)
        public_key = self.public_seed + roots.stateless + roots.stateful
        return Vector(name, verdict, message, context, public_key, bytes([FXMSS_HEIGHT]) + signature)


def stateless_vectors(reference):
    maker = StatelessMaker(reference, "stateless")
    true, own_stateful, other = maker.true_root, maker.stateful_root, maker.other_root
    vectors = [
        maker.vector("stateless-valid", "accepted", Roots(true, own_stateful)),
        maker.vector("stateless-root-differs-at-byte-8", "stateless-root",
                     Roots(with_byte_changed(true, 8), own_stateful)),
        maker.vector("stateless-root-differs-at-byte-15", "stateless-root",
                     Roots(with_last_byte_changed(true), own_stateful)),
        maker.vector("stateless-root-differs-in-both-halves", "stateless-root",
                     Roots(with_both_halves_changed(true), own_stateful)),
        maker.vector("stateless-climb-gives-the-other-root", "stateless-root", Roots(other, true)),
        maker.vector("stateless-zero-stateful-root", "accepted", Roots(true, ZERO_ROOT)),
        maker.vector("stateless-zero-stateless-root", "stateless-root", Roots(ZERO_ROOT, own_stateful)),
        maker.vector("stateless-context-of-256-bytes", "context", Roots(true, own_stateful),
                     context=bytes(WRAPPING_CONTEXT_BYTES)),
    ]
    longer = maker.vector("stateless-trailing-byte", "length", Roots(true, own_stateful))
    vectors.append(longer._replace(signature=longer.signature + b"\0"))
    string_label = label_with_an_early_zero(
        "stateless-root-differs-after-a-zero-byte",
        lambda candidate: StatelessMaker(reference, candidate).true_root)
    string_maker = StatelessMaker(reference, string_label)
    vectors.append(string_maker.vector(
        string_label, "stateless-root",
        Roots(with_last_byte_changed(string_maker.true_root), string_maker.stateful_root)))
    return vectors


def hexadecimal(data):
    return data.hex() if data else "-"


def line_of(vector):
    fields = (vector.message, vector.context, vector.public_key, vector.signature)
    return " ".join([vector.label, vector.verdict] + [hexadecimal(field) for field in fields])


def check_with_reference(reference, vector):
    is_accepted = reference.shrincs_verify(vector.message, vector.signature, vector.context, vector.public_key)
    if is_accepted != (vector.verdict == "accepted"):
        raise SystemExit(f"{vector.label}: the reference says {is_accepted}, expected {vector.verdict}")


def checked_vectors(reference):
    vectors = stateful_vectors(reference) + stateless_vectors(reference)
    for vector in vectors:
        check_with_reference(reference, vector)
    return vectors


def main():
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    vectors = checked_vectors(load_reference(sys.argv[1]))
    header = ("# label verdict message context public_key signature\n"
              "# Made with impl/shrincs.py of SHRINCS/shrincs-bip@dfc4508 by make_isolating_vectors.py. See README.md.\n")
    lines = "".join(line_of(vector) + "\n" for vector in vectors)
    pathlib.Path(sys.argv[2]).write_text(header + lines, encoding="ascii")
    print(f"{len(vectors)} vectors, {sum(vector.verdict == 'accepted' for vector in vectors)} accepted")


if __name__ == "__main__":
    main()
