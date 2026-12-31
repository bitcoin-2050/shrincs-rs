# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
"""Makes the vector files of tests/data again with the reference of BIP 363, and compares.

Usage: python3 -I tests/differential/check_vectors.py <folder of shrincs.py>

shrincs.py is the file impl/shrincs.py of https://github.com/SHRINCS/shrincs-bip at commit dfc4508. When the
BIP changes, change REFERENCE_SHA256 in make_isolating_vectors.py and run this: it says which vectors the
new text no longer gives. It takes a few minutes.
"""

import importlib.util
import pathlib
import sys

TESTS_FOLDER = pathlib.Path(__file__).resolve().parent.parent
DATA_FOLDER = TESTS_FOLDER / "data"


def load_vector_maker():
    path = TESTS_FOLDER / "differential" / "make_isolating_vectors.py"
    specification = importlib.util.spec_from_file_location("make_isolating_vectors", path)
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    return module


def bytes_of(field):
    return b"" if field == "-" else bytes.fromhex(field)


def fields_of_each_line(file_name):
    lines = (DATA_FOLDER / file_name).read_text(encoding="ascii").splitlines()
    return [line.split(" ") for line in lines if not line.startswith("#")]


def signing_differences(reference):
    """The lines whose key or signature the reference no longer makes."""
    lines = fields_of_each_line("signing-0e04c857.txt")
    differences = []
    for number, fields in enumerate(lines, start=1):
        seed, structure, counter, randomness, message, context, secret_key, public_key, signature = fields
        made_keys = reference.shrincs_keygen(bytes_of(seed), bytes_of(structure))
        made_signature = reference.shrincs_sign(
            bytes_of(message), bytes_of(context), bytes_of(secret_key),
            None if counter == "-" else int(counter), None if randomness == "-" else bytes_of(randomness))
        if tuple(made_keys) != (bytes_of(secret_key), bytes_of(public_key)) or made_signature != bytes_of(signature):
            differences.append(f"signing line {number}")
    return len(lines), differences


def verdict_differences(reference):
    """The signatures on which the reference gives another verdict."""
    lines = fields_of_each_line("reference-0e04c857.txt")
    differences = []
    for label, expected, message, context, public_key, signature in lines:
        is_accepted = reference.shrincs_verify(
            bytes_of(message), bytes_of(signature), bytes_of(context), bytes_of(public_key))
        if is_accepted != (expected == "1"):
            differences.append(label)
    return len(lines), differences


def isolating_differences(reference, maker):
    """The isolating signatures that come out different."""
    recorded = fields_of_each_line("isolating-dfc4508.txt")
    made = [maker.line_of(vector).split(" ") for vector in maker.checked_vectors(reference)]
    if len(made) != len(recorded):
        return len(recorded), [f"{len(made)} isolating vectors made, {len(recorded)} recorded"]
    return len(recorded), [old[0] for old, new in zip(recorded, made) if old != new]


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    maker = load_vector_maker()
    reference = maker.load_reference(sys.argv[1])
    differences = []
    for name, (count, found) in (
            ("signed cases made again", signing_differences(reference)),
            ("signatures verified again", verdict_differences(reference)),
            ("isolating signatures made again", isolating_differences(reference, maker))):
        print(f"{count} {name}, {len(found)} differences", flush=True)
        differences += found
    if differences:
        raise SystemExit("the reference no longer gives: " + ", ".join(differences))


if __name__ == "__main__":
    main()
