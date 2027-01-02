# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
"""Plants one fault at a time in a copy of the crate, and runs the tests: every fault must be caught.

Usage: python3 -I tests/plant_faults.py <empty folder> [part of the name of the faults to plant]
       python3 -I tests/plant_faults.py --texts    says only whether each fault still finds the text it changes

The copies go into the folder given, one for each of the faults tried at the same time. A fault is a change
that compiles and that a hurried programmer could write: a root compared on 8 bytes, a counter read on one
byte, a length not checked. The program ends with an error if the tests pass on a fault, or if they fail
without one. It takes some minutes.

The faults of an engine on instructions are planted where the crate chooses this engine: on a processor that has
the instructions. CARGO_BUILD_TARGET chooses another target, whose programs need a runner.
"""

import collections
import concurrent.futures
import os
import pathlib
import queue
import re
import shutil
import subprocess
import sys

CRATE = pathlib.Path(__file__).resolve().parent.parent
NOT_COPIED = shutil.ignore_patterns("target", ".git", "fuzz", "wiping-test", "reproduce-results")
# The tests that a fault can break, those that catch the most first: the first program that fails is enough.
TEST_PROGRAMS = (("--test", "isolating_vectors"), ("--test", "changed_keys"), ("--test", "keys"),
                 ("--test", "state_record"), ("--lib",),
                 ("--test", "signer"),
                 ("--test", "verify_refusals"), ("--test", "signing_vectors"), ("--test", "reference_vectors"),
                 ("--test", "state_store"), ("--release", "--test", "deep_trees"))
# The threads that the crate opens are tested with the feature that opens them.
TESTS_WITH_THREADS = ("--features", "parallel", "--lib", "threads")
# A fault that lets a tree of 2^33 leaves through never ends.
TEST_TIMEOUT_SECONDS = 600
FAULTS_AT_ONCE = min(4, os.cpu_count() or 1)

Change = collections.namedtuple("Change", "file old new")

VERIFY, SIGNATURE, INDEXES, PARAMS = "src/verify.rs", "src/signature.rs", "src/indexes.rs", "src/params.rs"
DIGEST, GRINDING, KEYS, STATE, SIGN = (
    "src/message_digest.rs", "src/fxmss_sign.rs", "src/keys.rs", "src/state.rs", "src/sign.rs")
CHAINS, TREES, WOTS = "src/chains.rs", "src/trees.rs", "src/wots.rs"
ARM_LANES, X86_LANES = "src/sha256_arm_lanes.rs", "src/sha256_x86_lanes.rs"
AVX2_LANES, AVX2_WORK = "src/avx2_lanes.rs", "src/avx2_tweakable.rs"
AVX2_HASHES, AVX2_VECTORS = "src/avx2_hashes.rs", "src/avx2_vectors.rs"
ARM_HASHES, ARM_WORK, ARM_VECTORS = "src/arm_hashes.rs", "src/arm_tweakable.rs", "src/arm_vectors.rs"
SIGNER, TREEHASH, STATELESS = "src/signer.rs", "src/treehash.rs", "src/stateless_trees.rs"
HYPERTREE = "src/slh_dsa_sign.rs"

SUM_CHECK = "    if index_sum == WOTS_C_CONSTANT_SUM {"
INDEX_CHECK = "    if !index_fits_depth(leaf_index, leaf_depth) {"
MASKED_INDEX = """    let leaf_index = if index_fits_depth(leaf_index, leaf_depth) {
        leaf_index
    } else {
        leaf_index & ((1 << leaf_depth) - 1)
    };
    if false {"""
COUNTER_REFUSAL = """        Err(rejected) => Some(VerifyError::WotsCCounterRejected {
            counter: rejected.counter,
        }),
"""
STATEFUL_LENGTH_CHECK = "    if length_bytes != expected_length_bytes {"
STATELESS_LENGTH_CHECK = "    if signature_bytes.len() != SHRINCS_SL_SIGNATURE_SIZE_BYTES {"
STATEFUL_CLIMB = "    match stateful_root_from_signature("
STATELESS_START = "    let digest_key = DigestKey {\n        randomizer: signature.randomizer,\n" \
                  "        public_seed: &public_key.public_seed,\n        root: &public_key.stateless_root,"
STATELESS_BINDING = "BoundMessage::new(checked_context, &public_key.stateful_root, message)"
STATEFUL_BINDING = "BoundMessage::new(checked_context, &public_key.stateless_root, message)"
CONTEXT_CHECK = "        if bytes.len() > MAX_CONTEXT_SIZE_BYTES {"
BOUND_HEADER = "header: [PURE_SIGNATURE_DOMAIN_BYTE, context.length_byte],"
HEADER_WITHOUT_LENGTH = "header: [PURE_SIGNATURE_DOMAIN_BYTE, 0 * context.length_byte],"
SIGNER_VERIFICATION = "        Err(_refusal) => Err(SignError::InconsistentSecretKey),"
STORE, EXAMPLE_SIGNER = "examples/stateful_signer/store.rs", "examples/stateful_signer/signer.rs"

# Every counter below the one of the signature is tried, as a signer would.
LEAST_COUNTER_CHECK = """    let least_address = crate::address::Address::wots_c_grind(AddressPrefix {
        height: signature.leaf.height,
        index: u64::from(signature.leaf.index),
    });
    for counter in 0..signature.wots.counter {
        let least_hash = hashes.grind_hash(&least_address, &message_digest, counter);
        if crate::indexes::wots_c_constant_sum_indexes(&least_hash).is_some() {
            return Some(VerifyError::WotsCCounterRejected {
                counter: signature.wots.counter,
            });
        }
    }
"""


def accepted_when(path_name, condition):
    """The lines that accept the root of a path, and the same with another condition."""
    right_condition = f"root == public_key.{path_name}_root"
    line = f"        Ok(root) if {right_condition} => None," if path_name == "stateful" else f"    if {right_condition} {{"
    return Change(VERIFY, line, line.replace(right_condition, condition))


def zero_root_answer(root, answer):
    return f"    if public_key.{root} == [0; 16] {{\n        return {answer};\n    }}\n"


FAULTS = {
    # What a stateful signature says of itself.
    "no digit-sum check": [Change(INDEXES, SUM_CHECK, SUM_CHECK.replace("== WOTS_C_CONSTANT_SUM", "< 100_000"))],
    "digit sum of 240 or more": [Change(INDEXES, SUM_CHECK, SUM_CHECK.replace("==", ">="))],
    "digit sum of 240 or less": [Change(INDEXES, SUM_CHECK, SUM_CHECK.replace("==", "<="))],
    "verifier that ignores the digit sum": [
        Change(VERIFY, COUNTER_REFUSAL, "        Err(_) => None,\n")],
    "no range check of the leaf index": [Change(SIGNATURE, INDEX_CHECK, INDEX_CHECK.replace("if ", "if false && "))],
    "leaf index masked instead of checked": [
        Change(SIGNATURE, INDEX_CHECK, MASKED_INDEX)],
    "leaf index checked one too far": [
        Change(SIGNATURE, "leaf_index < (1 << depth_bits)", "leaf_index <= (1 << depth_bits)")],
    "leaf index on more than 4 bytes": [
        Change(PARAMS, "    if leaf_depth as u32 >= FXMSS_INDEX_BITS {\n        return ceildiv(FXMSS_INDEX_BITS as usize, 8);",
               "    if leaf_depth >= 64 {\n        return 8;"),
        Change(PARAMS, "const _: () = assert!(SHRINCS_SF_SIGNATURE_SIZE_MAX_BYTES == 4615);\n", ""),
        Change(SIGNATURE, "    let index_bytes = leaf.index.to_be_bytes();",
               "    let index_bytes = u64::from(leaf.index).to_be_bytes();")],
    "leaf index on depth / 8 + 1 bytes": [
        Change(PARAMS, "    ceildiv(leaf_depth as usize, 8)\n}", "    leaf_depth as usize / 8 + 1\n}")],
    "only the usual leaf indexes below depth 32": [
        Change(SIGNATURE, INDEX_CHECK, INDEX_CHECK.replace(" {", " || (leaf_depth > 32 && leaf_index > 1) {"))],
    "counter read on one byte": [
        Change(SIGNATURE, "        signature_bytes[counter_offset],\n", "        0,\n")],
    "only the smallest counter accepted": [
        Change(VERIFY, STATEFUL_CLIMB, LEAST_COUNTER_CHECK + STATEFUL_CLIMB)],
    # Lengths.
    "bytes after a stateful signature ignored": [
        Change(SIGNATURE, STATEFUL_LENGTH_CHECK, STATEFUL_LENGTH_CHECK.replace("!=", "<")),
        Change(SIGNATURE, "&signature_bytes[path_offset..length_bytes]",
               "&signature_bytes[path_offset..expected_length_bytes]")],
    "bytes after a stateless signature ignored": [
        Change(SIGNATURE, STATELESS_LENGTH_CHECK, STATELESS_LENGTH_CHECK.replace("!=", "<"))],
    "kind of signature taken from its length": [
        Change(SIGNATURE, "    if indicator == FXMSS_HEIGHT {", STATELESS_LENGTH_CHECK.replace("!=", "=="))],
    "long public keys accepted": [
        Change(VERIFY, "        if bytes.len() != PUBLIC_KEY_SIZE_BYTES {", "        if bytes.len() < PUBLIC_KEY_SIZE_BYTES {")],
    "context length not checked": [Change(DIGEST, CONTEXT_CHECK, CONTEXT_CHECK.replace("if ", "if false && "))],
    "context of 255 bytes refused": [Change(DIGEST, CONTEXT_CHECK, CONTEXT_CHECK.replace(">", ">="))],
    # What the message binds.
    "context not bound": [
        Change(DIGEST, "            context: context.bytes,", "            context: &[],"),
        Change(DIGEST, BOUND_HEADER, HEADER_WITHOUT_LENGTH),
        Change(DIGEST, "    bytes: &'input [u8],\n    length_byte: u8,",
               "    #[allow(dead_code)]\n    bytes: &'input [u8],\n    length_byte: u8,")],
    "context length not bound": [
        Change(DIGEST, BOUND_HEADER, HEADER_WITHOUT_LENGTH)],
    "stateful path that does not bind the stateless root": [
        Change(VERIFY, STATEFUL_BINDING, STATEFUL_BINDING.replace("stateless", "stateful"))],
    "stateless path that does not bind the stateful root": [
        Change(VERIFY, STATELESS_BINDING, STATELESS_BINDING.replace("stateful", "stateless"))],
    "checksum on one byte": [
        Change(INDEXES, "    let checksum = WOTS_TW_CHECKSUM_MAX - index_sum;",
               "    let checksum = (WOTS_TW_CHECKSUM_MAX - index_sum) % 256;")],
    "hypertree index on 32 bits": [
        Change(DIGEST, "% (1 << SPHX_TREE_INDEX_BITS),", "% (1 << (SPHX_TREE_INDEX_BITS - 4)),")],
    # The roots.
    "stateful root refused when it is zeros": [
        Change(VERIFY, STATEFUL_CLIMB,
               zero_root_answer("stateful_root", "Some(VerifyError::StatefulRootMismatch)") + STATEFUL_CLIMB),
        Change(VERIFY, STATELESS_START,
               zero_root_answer("stateful_root", "Some(VerifyError::StatelessRootMismatch)") + STATELESS_START)],
    "stateful root of zeros that accepts any signature": [
        Change(VERIFY, STATEFUL_CLIMB, zero_root_answer("stateful_root", "None") + STATEFUL_CLIMB)],
    "stateful path that also accepts the stateless root": [
        accepted_when("stateful", "root == public_key.stateful_root || root == public_key.stateless_root")],
    "stateless path that also accepts the stateful root": [
        accepted_when("stateless", "root == public_key.stateless_root || root == public_key.stateful_root")],
    # The signer.
    "last leaf of an unbalanced tree used twice": [
        Change(KEYS, "                height: FXMSS_HEIGHT - self.depth,\n                index: 0,",
               "                height: FXMSS_HEIGHT - self.depth,\n                index: 1,")],
    "record whose counter does not move": [
        Change(STATE, "encode_record(&public_key, counter + 1)", "encode_record(&public_key, counter)")],
    "signer that skips the smallest counter": [
        Change(GRINDING, "    for first_counter in (0..=u32::from(u16::MAX)).step_by(MAX_LANES) {",
               "    let mut is_skipped = false;\n"
               "    for first_counter in (0..=u32::from(u16::MAX)).step_by(MAX_LANES) {"),
        Change(GRINDING, "                return Some((counter, indexes));",
               "                if !is_skipped {\n                    is_skipped = true;\n                    continue;\n"
               "                }\n                return Some((counter, indexes));")],
    "every key called consistent": [
        Change(KEYS, "        regenerated.public_key().to_bytes() == self.public_key().to_bytes()",
               "        regenerated.public_key().to_bytes().len() == self.public_key().to_bytes().len()")],
    "record given to an inconsistent key": [
        Change(STATE, "        if !secret_key.is_consistent(engine) {",
               "        if false && !secret_key.is_consistent(engine) {")],
    "signature with a state given whatever its verification says": [
        Change(SIGN, SIGNER_VERIFICATION, SIGNER_VERIFICATION.replace("Err(SignError::InconsistentSecretKey)", "Ok(signature)"))],
    "signature with a state given without its verification": [
        Change(SIGN, "    given_only_if_verified(signature, |bytes| {\n"
                     "        verify_with_engine(engine, message, bytes, context, &public_key)\n    })",
               "    let _ = &public_key;\n    Ok(signature)")],
    "another refusal for a leaf past the tree": [
        Change(SIGN, ".ok_or(SignError::StatefulBudgetSpent { counter })?;", ".ok_or(SignError::WotsCGrindExhausted)?;")],
    "message one byte too long accepted": [
        Change(PARAMS, "    length_bytes > MAX_MESSAGE_SIZE_BYTES\n", "    length_bytes > MAX_MESSAGE_SIZE_BYTES + 1\n")],
    "longest message mistyped": [
        Change(PARAMS, "MAX_MESSAGE_SIZE_BYTES: u64 = (1 << 61) - 384;", "MAX_MESSAGE_SIZE_BYTES: u64 = (1 << 60) - 384;")],
    "length of a message not checked by the signer": [
        Change(SIGN, "    if is_message_too_long(message_length_bytes) {", "    if false && is_message_too_long(message_length_bytes) {")],
    "key of the other shape called the one that is wanted": [
        Change(KEYS, "        self.structure == structure && self.is_consistent(engine)",
               "        self.structure.depth() == structure.depth() && self.is_consistent(engine)")],
    "reservation of another key accepted": [
        Change(SIGN, "    if public_key != secret_key.public_key().to_bytes() {",
               "    if false && public_key != secret_key.public_key().to_bytes() {")],
    "additional randomness ignored": [
        Change(SIGN, "additional_randomness.unwrap_or(&secret_key.public_seed);",
               "additional_randomness.and(None).unwrap_or(&secret_key.public_seed);")],
    "long secret keys accepted": [
        Change(KEYS, "<&[u8; SECRET_KEY_SIZE_BYTES]>::try_from(bytes).map_err(|_| length_error)?;",
               "bytes.first_chunk::<SECRET_KEY_SIZE_BYTES>().ok_or(length_error)?;")],
    # The state record.
    "damaged record accepted": [
        Change(STATE, "        if encode_record(public_key, next_counter) != *record {",
               "        if encode_record(public_key, next_counter)[..8] != record[..8] {")],
    "record of another format accepted": [
        Change(STATE, "        if encode_record(public_key, next_counter) != *record {",
               "        if encode_record(public_key, next_counter)[8..] != record[8..] {")],
    "record of another key accepted": [
        Change(STATE, "        if fields.public_key != secret_key.public_key().to_bytes() {",
               "        if false && fields.public_key != secret_key.public_key().to_bytes() {")],
    "one leaf more than the tree has": [
        Change(STATE, "        if counter >= budget {", "        if counter > budget {")],
    # The structure and the lengths.
    "unknown shape accepted": [
        Change(KEYS, "            _ => return Err(invalid),", "            _ => TreeShape::Balanced,")],
    "stateful signature shorter than the shortest": [
        Change(SIGNATURE, "    if is_too_short || is_too_long {", "    if is_too_long {")],
    "tree of depth 0": [Change(KEYS, "        if depth == 0 || is_too_deep {", "        if is_too_deep {")],
    "balanced tree of depth 33": [
        Change(KEYS, "depth > BXMSS_MAX_DEPTH;", "depth > BXMSS_MAX_DEPTH + 1;")],
    # The bounds of the chains.
    "step of more chains than sorted": [
        Change(CHAINS, "        let walking_count = at_most(walking_count, self.sorted_count());\n", "")],
    "chain put past the last place": [
        Change(CHAINS, "        if slot >= CAPACITY {\n            return;\n        }\n", "")],
    "value given back past the last one": [Change(CHAINS, "            if position < values.len() {", "            if true {")],
    "chain without a start index": [
        Change(CHAINS, "at_most(values.len(), walk.start_indexes.len());", "values.len();")],
    "chain without a step count": [
        Change(CHAINS, "    at_most(started, walk.step_counts.len())", "    started")],
    "chain of a key without an address": [
        Change(CHAINS, "    if key_number >= walk.key_addresses.len() {", "    if false {")],
    "keys without chains": [
        Change(CHAINS, "    if walk.chains_per_key == 0 {", "    if false {")],
    "step count above the last step": [
        Change(CHAINS, "at_most(usize::from(step_counts[chain]), MAX_STEPS);", "usize::from(step_counts[chain]);")],
    "start index above the last one": [
        Change(WOTS, "last_index.saturating_sub(start_indexes[chain]);", "last_index - start_indexes[chain];")],
    "path above the root of the tree": [
        Change(TREES, "parent_height.saturating_add(1);", "parent_height + 1;")],
}

# The same wrong comparisons of a root, on each path. The string stops at the first zero byte.
for path_name in ("stateful", "stateless"):
    public_root = f"public_key.{path_name}_root"
    wrong_comparisons = {
        "never compared": f"true || root == {public_root}",
        "compared on 8 bytes": f"root[..8] == {public_root}[..8]",
        "compared on 15 bytes": f"root[..15] == {public_root}[..15]",
        "compared from its second byte": f"root[1..] == {public_root}[1..]",
        "compared as a string":
            f"root.iter().take_while(|byte| **byte != 0).eq({public_root}.iter().take_while(|byte| **byte != 0))",
        "compared with its halves folded":
            f"(0..8).all(|position| root[position] ^ root[position + 8] "
            f"== {public_root}[position] ^ {public_root}[position + 8])",
    }
    for description, wrong_comparison in wrong_comparisons.items():
        FAULTS[f"{path_name} root {description}"] = [accepted_when(path_name, wrong_comparison)]


FAULTS["signature without state given although the second one differs"] = [
    Change(SIGN, "    if !second.is_the_same() {", "    if false && !second.is_the_same() {")]
FAULTS["signature without state given for a key that has changed"] = [
    Change(SIGN, "second.is_the_same() && !has_the_root_of_the_key {", "second.is_the_same() && false {")]
FAULTS["second computation that compares nothing"] = [
    Change("src/signature_writer.rs", "            None => self.has_difference = true,", "            None => self.remaining = &[],")]

# What the trees of the signer, kept or not, could get wrong.
FAULTS.update({
    "signer made from a key whose stateless root differs": [Change(
        SIGNER, "nodes.top.last() == Some(&secret_key.stateless_root)", "true")],
    "signer made from a key whose stateful root differs": [Change(
        SIGNER, "stateful.root() == secret_key.stateful_root", "true")],
    "key of a tree too deep to keep never checked": [Change(
        SIGNER, "            None => secret_key.is_consistent(engine),", "            None => true,")],
    "compressions of the other threads lost": [Change(
        "src/threads.rs", "                    hashes.count_compressions(compressions);\n", "                    let _ = compressions;\n")],
    # The example that keeps a state in a file: whoever copies it takes its mistakes too.
    "record that is not flushed": [Change(
        STORE, "            || temporary.sync_all(),\n", "            || Ok(()),\n"),
        Change(STORE, "            DiskStep::FlushRecord,\n", "            DiskStep::Write,\n")],
    "leaf given though the record is not stored": [Change(
        STORE, "        self.write_record(&record, before_step)?;\n", "        self.write_record(&record, before_step).ok();\n")],
    "record with two names opened": [Change(
        STORE, "Ok(entry.is_symlink() || entry.nlink() != 1)", "Ok(entry.is_symlink() || entry.nlink() == 0)")],
    "key of the example that everyone reads": [Change(STORE, "        options.mode(0o600);", "        options.mode(0o644);")],
    "key of the example that replaces another": [Change(
        STORE, "        .create_new(true)\n", "        .create(true)\n        .truncate(true)\n")],
    "state of the example made again when it is missing": [Change(
        EXAMPLE_SIGNER, "        let store = FileStateStore::open(&record_path, &secret_key)?;\n",
        "        let store = FileStateStore::open(&record_path, &secret_key)\n"
        "            .or_else(|_| FileStateStore::create(&record_path, &secret_key))?;\n")],
    "path of a kept unbalanced tree that forgets the spine": [Change(
        GRINDING, "usize::from(leaf.index == 1)", "0")],
    "path of a kept balanced tree with the ancestor in the place of its sibling": [Change(
        TREEHASH, "usize::try_from((leaf_index >> height) ^ 1)", "usize::try_from(leaf_index >> height)")],
    "path in a chunk that is not the one of the leaf": [Change(
        TREEHASH, "tree.wanted_leaf >> tree.chunk_height() == *chunk_number as u64", "*chunk_number == 0")],
    "layers that all sign with the first leaf": [Change(
        STATELESS, "tree_index >>= SPHX_XMSS_HEIGHT;", "")],
    "values of a layer not compared with the root of its tree": [Change(
        HYPERTREE, "if root != self.tree.root {", "if false && root != self.tree.root {")],
})

# What a wrong use of the instructions gives: a vector in another order, a round too few, a lane forgotten.
ARM_FAULTS = {
    "ARM: rounds on the state they just changed": [Change(
        ARM_LANES, "vsha256h2q_u32(lane.efgh, lane.abcd, round_input)",
        "vsha256h2q_u32(lane.efgh, abcd_after, round_input)")],
    "ARM: schedule from the wrong words": [Change(
        ARM_LANES, "vsha256su1q_u32(with_sigma_zero, third, fourth)",
        "vsha256su1q_u32(with_sigma_zero, second, fourth)")],
    "ARM: one group of schedule words too few": [Change(
        ARM_LANES, "const SCHEDULE_EXTENSION_GROUPS: usize = 12;", "const SCHEDULE_EXTENSION_GROUPS: usize = 11;")],
    "ARM: state from before the block not added": [Change(
        ARM_LANES, "        lanes[lane].efgh = vaddq_u32(lanes[lane].efgh, lanes_before_block[lane].efgh);\n", "")],
    "ARM: word 5 without the index": [Change(
        ARM_HASHES, "            with_high_halves(index_words, value[0]),", "            with_high_halves(zero(), value[0]),")],
    "ARM: rounds 4 to 7 with the constant of another round": [Change(
        ARM_HASHES, "sum(sum(e, round_constant(7)), word_7)", "sum(sum(e, round_constant(6)), word_7)")],
    "ARM: majority of the wrong three": [Change(
        ARM_HASHES, "majority(a_6, a_5, a_4)", "majority(a_6, a_5, a)")],
    "ARM: padding of a pair forgotten": [Change(
        ARM_HASHES, "straddling(right[3], repeated(PADDING_START << 16)),", "straddling(right[3], zero()),")],
    "ARM: length of a list of values without its address": [Change(
        ARM_HASHES, "length_words(ADDRESS_SIZE_BYTES + HASH_SIZE_BYTES * value_count)",
        "length_words(HASH_SIZE_BYTES * value_count)")],
    "ARM: first four rounds of a group that never change": [Change(
        ARM_WORK, "if high_half.is_none() || high_half != self.high_half {", "if false {")],
    "ARM: group on both sides of 65,536 taken for a whole one": [Change(
        ARM_WORK, "(last_index >> HIGH_HALF == high_half).then_some(high_half)", "Some(high_half)")],
    "ARM: chains left over by the groups that do not walk": [Change(
        ARM_WORK, "if !walking_count.is_multiple_of(LANES) {", "if false {")],
    "ARM: hash index of the chains left over that does not move": [Change(
        ARM_WORK, "self.first_index_words[group][lane] + (step << HIGH_HALF)", "self.first_index_words[group][lane]")],
    "ARM: hash index of a group that does not move": [Change(
        ARM_WORK, "sum(index_words[walking_group], repeated(1 << HIGH_HALF))", "index_words[walking_group]")],
    "ARM: counter that is not the smallest": [Change(
        ARM_WORK, "if sum_of_digits(hashes[lane]) == digit_sum {\n            return Some(lane);",
        "if sum_of_digits(hashes[LANES - 1 - lane]) == digit_sum {\n            return Some(LANES - 1 - lane);")],
    "ARM: node taken for its sibling": [Change(
        ARM_VECTORS, "0_u32.wrapping_sub(node_index & 1)", "0_u32.wrapping_sub(!node_index & 1)")],
    "ARM: last two FORS trees that do not climb": [Change(
        ARM_WORK, "            trees.climb_last_two(&head, height, &mut nodes);\n", "")],
    "ARM: compressions of a work not counted": [Change(
        ARM_WORK, "        steps + blocks_of_values(chain_count)\n", "        steps\n")],
    "ARM: engine never chosen": [Change(
        ARM_LANES, """is_aarch64_feature_detected!("sha2").then_some""", "false.then_some")],
}

X86_FAULTS = {
    "x86-64: the two halves of the state exchanged": [Change(
        X86_LANES, "_mm_sha256rnds2_epu32(lane.cdgh, lane.abef, round_input)",
        "_mm_sha256rnds2_epu32(lane.abef, lane.cdgh, round_input)")],
    "x86-64: the same two round inputs twice": [Change(
        X86_LANES, "const HIGH_WORDS_TO_LOW: i32 = 0x0e;", "const HIGH_WORDS_TO_LOW: i32 = 0x04;")],
    "x86-64: schedule without the word seven back": [Change(
        X86_LANES, "_mm_add_epi32(with_sigma_zero, seven_back)", "_mm_add_epi32(with_sigma_zero, third)")],
    "x86-64: one group of schedule words too few": [Change(
        X86_LANES, "const SCHEDULE_EXTENSION_GROUPS: usize = 12;", "const SCHEDULE_EXTENSION_GROUPS: usize = 11;")],
    "x86-64: state from before the block not added": [Change(
        X86_LANES, "        lane.cdgh = _mm_add_epi32(lane.cdgh, lane_before.cdgh);\n", "")],
    "x86-64: the odd last lane forgotten": [Change(
        X86_LANES, "        compress_loaded_blocks(std::array::from_mut(lane));\n", "        let _ = lane;\n")],
    "x86-64: engine never chosen": [Change(
        X86_LANES, "        has_instructions.then_some", "        (has_instructions && false).then_some")],
}

AVX2_FAULTS = {
    "AVX2: a rotation of another round function": [Change(
        AVX2_VECTORS, "rotated::<22, 10>(words)", "rotated::<25, 7>(words)")],
    "AVX2: schedule that shifts one bit too few": [Change(
        AVX2_VECTORS, "_mm256_srli_epi32::<10>(words)", "_mm256_srli_epi32::<9>(words)")],
    "AVX2: majority without its third word": [Change(
        AVX2_VECTORS, "different_bits(second, third)", "different_bits(second, first)")],
    "AVX2: values stored in the order of the vectors": [Change(
        AVX2_VECTORS, "    [first, second, third, fourth, fifth, sixth, seventh, eighth]\n}\n\n#[target_feature(enable = \"avx2\")]\n#[inline]\nfn store_two",
        "    [first, fifth, second, sixth, third, seventh, fourth, eighth]\n}\n\n#[target_feature(enable = \"avx2\")]\n#[inline]\nfn store_two")],
    "AVX2: node taken for its sibling": [Change(
        AVX2_VECTORS, "_mm256_srai_epi32::<31>(_mm256_slli_epi32::<31>(words))", "_mm256_srai_epi32::<31>(_mm256_slli_epi32::<30>(words))")],
    "AVX2: last lane of a search never looked at": [Change(
        AVX2_VECTORS, "(lane < LANES).then_some(lane)", "(lane < LANES - 1).then_some(lane)")],
    "AVX2: what the address gives to the schedule, one word off": [Change(
        AVX2_HASHES, "sum(head[2], small_sigma_0(head[3]))", "sum(head[2], small_sigma_0(head[2]))")],
    "AVX2: state from before the block not added": [Change(
        AVX2_HASHES, "        state[word] = sum(state[word], before[word]);\n", "        let _ = before[word];\n")],
    "AVX2: padding forgotten": [Change(
        AVX2_HASHES, "straddling(before, repeated(PADDING_START))", "straddling(before, zero())")],
    "AVX2: length without the block of the seed": [Change(
        AVX2_HASHES, "        SHA256_BLOCK_SIZE_BYTES + ADDRESS_SIZE_BYTES + value_count * HASH_SIZE_BYTES;",
        "        ADDRESS_SIZE_BYTES + value_count * HASH_SIZE_BYTES;")],
    "AVX2: chain that walks on past its own end": [Change(
        AVX2_WORK, "values = selected(still_walks, hashed, values);", "values = hashed;")],
    "AVX2: chain that stops one step early": [Change(
        AVX2_WORK, "is_greater(step_counts, repeated(step))", "is_greater(step_counts, repeated(step + 1))")],
    "AVX2: hash index that does not move": [Change(
        AVX2_WORK, "            index_words = sum(index_words, repeated(1 << HIGH_HALF));\n", "")],
    "AVX2: chains of the second key under the address of the first": [Change(
        AVX2_WORK, "&keys[places[lane] / chain_count]", "&keys[places[lane] / chain_count / MAX_LANES]")],
    "AVX2: value given to another chain than its own": [Change(
        AVX2_WORK, "write_chains(self.values, chains, store_values(reached));",
        "write_chains(self.values, chains.map(|chain| chain_count - 1 - chain), store_values(reached));")],
    "AVX2: head of a group of nodes that never changes": [Change(
        AVX2_WORK, "if high_halves != self.high_halves {", "if false && high_halves != self.high_halves {")],
    "AVX2: only the first index of a group looked at": [Change(
        AVX2_WORK, "    [first_index >> HIGH_HALF, last_index >> HIGH_HALF]", "    [first_index >> HIGH_HALF, (last_index & 0) >> HIGH_HALF]")],
    "AVX2: compressions of a work not counted": [Change(
        AVX2_WORK, "        sum_of_steps(step_counts) + blocks_of_values(chain_count)", "        sum_of_steps(step_counts)")],
    "AVX2: last two FORS trees that climb as the first ones": [Change(
        AVX2_WORK, "eight_places(first, SPHX_FORS_COUNT)", "eight_places(first % LANES, LANES)")],
    "AVX2: engine never chosen": [Change(
        AVX2_LANES, """is_x86_feature_detected!("avx2").then_some""", """(is_x86_feature_detected!("avx2") && false).then_some""")],
}


ENGINE_FAULTS = {"arm-sha2-lanes": ARM_FAULTS, "x86-sha-ni-lanes": X86_FAULTS, "x86-avx2-lanes": AVX2_FAULTS}
# Says which engine the crate chooses on the processor that runs it.
ENGINE_EXAMPLE = """fn main() {
    println!("{}", bitcoin2050_shrincs::Sha256Engine::fastest().name());
}
"""


def plant(copy, name, changes):
    for change in changes:
        path = copy / change.file
        source = path.read_text(encoding="utf-8")
        if source.count(change.old) != 1:
            raise SystemExit(f"{name}: {change.file} does not hold this text once: {change.old}")
        path.write_text(source.replace(change.old, change.new), encoding="utf-8")


def restore(copy, changes):
    for change in changes:
        shutil.copyfile(CRATE / change.file, copy / change.file)


def failed_tests_of(copy, program):
    """The names of the tests of one program that failed, or None when all of them passed."""
    try:
        run = subprocess.run(["cargo", "test", *program], cwd=copy, env=cargo_environment(copy), capture_output=True, text=True,
                             check=False, timeout=TEST_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        return [f"the tests did not end in {TEST_TIMEOUT_SECONDS} seconds"]
    if run.returncode == 0:
        return None
    names = sorted(set(re.findall(r"^test (\S+) \.\.\. FAILED", run.stdout, re.MULTILINE)))
    if not names:
        raise SystemExit(f"the copy does not compile:\n{run.stderr[-3000:]}")
    return names


def failed_tests(copy):
    """The tests that failed in the first program that did, or None when every program passed."""
    for program in (*TEST_PROGRAMS, TESTS_WITH_THREADS):
        names = failed_tests_of(copy, program)
        if names is not None:
            return names
    return None


def cargo_environment(copy):
    # The faults are not written to please the linter.
    return {**os.environ, "CARGO_TARGET_DIR": str(copy.parent / "target"), "CARGO_PROFILE_TEST_OPT_LEVEL": "1",
            "RUSTFLAGS": os.environ.get("RUSTFLAGS", "") + " --cap-lints allow"}


def faults_of_the_engine(copy):
    """The faults of the engine that the crate chooses here. Those of an engine that never runs would go unseen."""
    example = copy / "examples/engine_name.rs"
    example.write_text(ENGINE_EXAMPLE, encoding="utf-8")
    run = subprocess.run(["cargo", "run", "--quiet", "--example", "engine_name"], cwd=copy, env=cargo_environment(copy),
                         capture_output=True, text=True, check=False)
    example.unlink()
    if run.returncode != 0:
        raise SystemExit(f"the engine cannot be known:\n{run.stderr[-3000:]}")
    return ENGINE_FAULTS.get(run.stdout.strip(), {})


def make_copies(work_folder):
    """The copies of the crate, each with its own build folder beside it. A fault takes one and gives it back."""
    copies = queue.SimpleQueue()
    for number in range(FAULTS_AT_ONCE):
        copy = work_folder / f"copy-{number}" / "crate"
        shutil.copytree(CRATE, copy, ignore=NOT_COPIED)
        copies.put(copy)
    return copies


def try_fault(copies, name, changes):
    copy = copies.get()
    try:
        plant(copy, name, changes)
        return failed_tests(copy)
    finally:
        restore(copy, changes)
        copies.put(copy)


def try_every_fault(copies, faults):
    """Each fault with the tests that failed on it, in the order of the list."""
    with concurrent.futures.ThreadPoolExecutor(FAULTS_AT_ONCE) as pool:
        attempts = {name: pool.submit(try_fault, copies, name, changes) for name, changes in faults.items()}
        for name, attempt in attempts.items():
            yield name, attempt.result()


def refuse_lost_faults(faults):
    """Stops before anything is built when the code has changed under a fault: its text must be there, once."""
    lost = [f"{name}: {change.file}" for name, changes in faults.items() for change in changes
            if (CRATE / change.file).read_text(encoding="utf-8").count(change.old) != 1]
    if lost:
        raise SystemExit("these faults no longer find the text they change:\n  " + "\n  ".join(lost))


def main():
    if len(sys.argv) not in (2, 3):
        raise SystemExit(__doc__)
    every_fault = {**FAULTS, **ARM_FAULTS, **X86_FAULTS, **AVX2_FAULTS}
    refuse_lost_faults(every_fault)
    if sys.argv[1] == "--texts":
        print(f"{len(every_fault)} faults find the text they change")
        print(f"in the code: {len(FAULTS)}, on ARM: {len(ARM_FAULTS)}, on x86-64: {len(X86_FAULTS)}, "
              f"on AVX2: {len(AVX2_FAULTS)}")
        return
    work_folder = pathlib.Path(sys.argv[1]).resolve()
    work_folder.mkdir(parents=True, exist_ok=True)
    if any(work_folder.iterdir()):
        raise SystemExit(f"{work_folder} is not empty")
    copies = make_copies(work_folder)
    failures_without_a_fault = try_fault(copies, "no fault", [])
    if failures_without_a_fault is not None:
        raise SystemExit(f"the tests fail without any fault: {', '.join(failures_without_a_fault)}")
    faults = {**FAULTS, **faults_of_the_engine(work_folder / "copy-0/crate")}
    chosen = {name: changes for name, changes in faults.items() if len(sys.argv) == 2 or sys.argv[2] in name}
    missed = []
    for name, failures in try_every_fault(copies, chosen):
        if failures is None:
            missed.append(name)
        print(f"{'MISSED' if failures is None else 'caught'}  {name}: {', '.join(failures or [])}", flush=True)
    print(f"{len(chosen)} faults planted, {len(chosen) - len(missed)} caught, {len(missed)} missed")
    if missed:
        raise SystemExit("the tests let through: " + "; ".join(missed))


if __name__ == "__main__":
    main()
