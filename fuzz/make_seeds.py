# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
"""Writes the first inputs of the fuzz targets, from the vectors of the tests.

Usage: python3 fuzz/make_seeds.py <output folder>

  <output folder>/verify_engines   one input per reference signature, in the layout verify_engines.rs reads
  <output folder>/decode_keys      the secret and public keys of the signed cases
  <output folder>/state_record     a valid record, a damaged one, and bytes that are no record

Without them the fuzzer never finds a signature, and never tries an input as long as one.
"""

import pathlib
import sys

DATA_FOLDER = pathlib.Path(__file__).resolve().parent.parent / "tests" / "data"
RECORD_BYTES = 96


def bytes_of(field):
    return b"" if field == "-" else bytes.fromhex(field)


def fields_of_each_line(file_name):
    lines = (DATA_FOLDER / file_name).read_text(encoding="ascii").splitlines()
    return [line.split(" ") for line in lines if line and not line.startswith("#")]


def verify_seeds():
    """Two bytes of message length, one of context length, one of key length, then the four fields."""
    seeds = {}
    for label, _accepted, message, context, public_key, signature in fields_of_each_line("reference-0e04c857.txt"):
        message, context, public_key = bytes_of(message), bytes_of(context), bytes_of(public_key)
        header = len(message).to_bytes(2, "big") + bytes([len(context), len(public_key)])
        seeds[f"{len(seeds):03d}-{label}"] = header + message + context + public_key + bytes_of(signature)
    return seeds


def key_seeds():
    seeds = {}
    for fields in fields_of_each_line("signing-0e04c857.txt"):
        secret_key, public_key = bytes_of(fields[6]), bytes_of(fields[7])
        seeds[f"secret-{len(seeds):02d}"] = secret_key
        seeds[f"public-{len(seeds):02d}"] = public_key
    return seeds


def record_seeds():
    """An even first byte: a counter, then changes of the record. An odd one: the record itself."""
    return {
        "valid-counter-0": bytes([0, 0]),
        "valid-last-counter": bytes([0, 200]),
        "spent-budget": bytes([0, 201]),
        "damaged-counter": bytes([0, 5, 63, 1]),
        "raw-bytes": bytes([1]) + b"SHRSTAT1".ljust(RECORD_BYTES, b"\0"),
    }


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    for target, seeds in (("verify_engines", verify_seeds()), ("decode_keys", key_seeds()),
                          ("state_record", record_seeds())):
        folder = pathlib.Path(sys.argv[1]) / target
        folder.mkdir(parents=True, exist_ok=True)
        for name, seed in seeds.items():
            (folder / name).write_bytes(seed)
        print(f"{len(seeds)} seeds in {folder}")


if __name__ == "__main__":
    main()
