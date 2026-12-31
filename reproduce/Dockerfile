# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
#
# What ../reproduce.sh runs in: the image of Rust 1.100.1 fixed by its digest, the packages Debian had on one
# day, and two more versions of Rust: the oldest one the crate announces, and the nightly one the fuzzer needs.
# It can compile for the other kind of processor too, which QEMU imitates. Once the image is built, nothing more
# is downloaded.

FROM rust:1.100.1-slim-trixie@sha256:ad7ede69a91f2774ba938f9beeb7971568f056854f269b7be7b27cfb4d72062e

# The archive of Debian, as it was on that day.
ARG DEBIAN_DAY=20261220T000000Z
RUN for suite in "debian trixie" "debian trixie-updates" "debian-security trixie-security"; do \
        echo "deb [check-valid-until=no signed-by=/usr/share/keyrings/debian-archive-keyring.gpg]" \
            "http://snapshot.debian.org/archive/${suite% *}/$DEBIAN_DAY ${suite#* } main"; \
    done > /etc/apt/sources.list \
    && rm /etc/apt/sources.list.d/debian.sources \
    && apt-get update \
    && apt-get install --yes --no-install-recommends clang cmake curl g++ make python3 qemu-user \
    && case $(uname -m) in \
        aarch64) other="gcc-x86-64-linux-gnu libc6-dev-amd64-cross" ;; \
        x86_64) other="gcc-aarch64-linux-gnu libc6-dev-arm64-cross" ;; \
    esac \
    && apt-get install --yes --no-install-recommends $other \
    && rm -rf /var/lib/apt/lists/*

ENV OLDEST_RUST=1.89.0 NIGHTLY_RUST=nightly-2026-12-20
RUN rustup component add clippy rustfmt \
    && rustup target add aarch64-unknown-linux-gnu x86_64-unknown-linux-gnu \
    && rustup toolchain install "$OLDEST_RUST" "$NIGHTLY_RUST" --profile minimal --no-self-update \
    && cargo install cargo-fuzz --version 0.13.2 --locked

COPY reproduce/fetch.sh /fetch.sh
RUN /fetch.sh /reference

COPY . /crate
WORKDIR /crate
RUN for folder in . fuzz wiping-test; do (cd "$folder" && cargo fetch --locked) || exit 1; done \
    && mkdir /results /work /c-library
ENV CARGO_NET_OFFLINE=true CARGO_TERM_COLOR=never PYTHONDONTWRITEBYTECODE=1
ENTRYPOINT ["python3", "reproduce/checks.py", "--results", "/results", "--work", "/work", "--reference", "/reference", \
    "--known-compilers"]
