#!/bin/sh
# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
#
# Downloads the reference of BIP 363, a Python program, at the commit this library follows, and refuses any
# other file. It is not in this repository.
# Usage: reproduce/fetch.sh <folder>
set -eu

folder=${1:?usage: reproduce/fetch.sh <folder>}
address=https://raw.githubusercontent.com/SHRINCS/shrincs-bip/dfc4508/impl/shrincs.py
expected_sha256=ce6c9188bf1dd2fd936decb1246c77a4548afecea51758f30126c6ed7596bead

sha256_of() {
    if command -v sha256sum > /dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d ' ' -f 1
}

mkdir -p "$folder"
if [ -f "$folder/shrincs.py" ]; then
    exit 0
fi
curl --fail --silent --show-error --location --output "$folder/shrincs.py.part" "$address"
received=$(sha256_of "$folder/shrincs.py.part")
if [ "$received" != "$expected_sha256" ]; then
    echo "$address: SHA-256 $received, expected $expected_sha256" >&2
    exit 1
fi
mv "$folder/shrincs.py.part" "$folder/shrincs.py"
