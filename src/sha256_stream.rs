// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! Incremental SHA-256 (FIPS 180-4, sections 5.1.1 and 6.2) and HMAC-SHA256 (RFC 2104),
//! over a counting [`HashEngine`].
//!
//! Used for the inputs longer than one block: the message digests `H_msg_sl` and
//! `H_msg_sf`, the multi-block tweakable hashes `T_sl`, `T_sf` and `T_k`, and the
//! message pseudorandom functions `PRF_msg_sl` and `PRF_msg_sf` (BIP 363, "Hash and
//! Pseudorandom Functions").

use crate::engine::{Block, HashEngine};
use crate::params::{SHA256_BLOCK_SIZE_BYTES, SHA256_DIGEST_SIZE_BYTES};
use crate::secret::wipe;
use crate::sha256_portable::{INITIAL_STATE, STATE_WORDS, Sha256State, WORD_SIZE_BYTES};

/// Section 5.1.1: the bit `1` right after the message.
const PADDING_START_BYTE: u8 = 0x80;
/// Section 5.1.1: the message length, in bits, as a 64-bit big-endian number.
const LENGTH_FIELD_SIZE_BYTES: usize = 8;
/// Where the length field starts in the last block.
const LENGTH_FIELD_OFFSET: usize = SHA256_BLOCK_SIZE_BYTES - LENGTH_FIELD_SIZE_BYTES;
const BITS_PER_BYTE: u64 = 8;
/// RFC 2104, section 2: the inner and outer pad bytes.
const HMAC_INNER_PAD_BYTE: u8 = 0x36;
const HMAC_OUTER_PAD_BYTE: u8 = 0x5c;

/// A SHA-256 computation in progress.
#[derive(Debug, Clone)]
pub(crate) struct Sha256Stream {
    state: Sha256State,
    pending: Block,
    pending_len_bytes: usize,
    absorbed_len_bytes: u64,
}

impl Sha256Stream {
    /// A computation with no input yet.
    pub(crate) fn new() -> Sha256Stream {
        Sha256Stream::resume(INITIAL_STATE, 0)
    }

    /// A computation that has already absorbed `absorbed_len_bytes` bytes, a whole number
    /// of blocks, into `state`: the cached `pk_seed` block of the tweakable hashes.
    pub(crate) fn resume(state: Sha256State, absorbed_len_bytes: u64) -> Sha256Stream {
        Sha256Stream {
            state,
            pending: [0; SHA256_BLOCK_SIZE_BYTES],
            pending_len_bytes: 0,
            absorbed_len_bytes,
        }
    }

    /// Appends `data` to the message.
    pub(crate) fn update(&mut self, hashing: &mut HashEngine, data: &[u8]) {
        // Lossless: no slice is longer than `u64::MAX` bytes on a supported target.
        self.absorbed_len_bytes = self.absorbed_len_bytes.wrapping_add(data.len() as u64);
        let mut position = 0;
        if self.pending_len_bytes > 0 {
            position = self.fill_pending(data, 0);
            if self.pending_len_bytes < SHA256_BLOCK_SIZE_BYTES {
                return;
            }
            hashing.compress_block(&mut self.state, &self.pending);
            self.pending_len_bytes = 0;
        }
        // Whole blocks go to the engine straight from `data`, without a copy.
        position = hashing.compress_whole_blocks(&mut self.state, data, position);
        self.fill_pending(data, position);
    }

    /// Copies the bytes of `data` from `position` on into the free end of the pending block, as
    /// many as it holds; returns the position after them.
    #[expect(
        clippy::indexing_slicing,
        reason = "the copy ends inside both: its length is the shorter of the two rooms"
    )]
    fn fill_pending(&mut self, data: &[u8], position: usize) -> usize {
        let free_len_bytes = SHA256_BLOCK_SIZE_BYTES - self.pending_len_bytes;
        let mut copied_len_bytes = data.len() - position;
        if copied_len_bytes > free_len_bytes {
            copied_len_bytes = free_len_bytes;
        }
        let pending_end = self.pending_len_bytes + copied_len_bytes;
        let copied_end = position + copied_len_bytes;
        self.pending[self.pending_len_bytes..pending_end]
            .copy_from_slice(&data[position..copied_end]);
        self.pending_len_bytes = pending_end;
        copied_end
    }

    /// Pads the message (section 5.1.1) and returns the digest.
    #[expect(
        clippy::indexing_slicing,
        reason = "a padding is at most `MAX_PADDING_LEN_BYTES` long"
    )]
    pub(crate) fn finalize(mut self, hashing: &mut HashEngine) -> [u8; SHA256_DIGEST_SIZE_BYTES] {
        let message_len_bits = self.absorbed_len_bytes.wrapping_mul(BITS_PER_BYTE);
        let (padding, padding_len_bytes) = padding(self.pending_len_bytes, message_len_bits);
        self.update(hashing, &padding[..padding_len_bytes]);
        state_to_digest(&self.state)
    }
}

/// Section 5.1.1: the `0x80` byte, the zeros that end the padded message on a block
/// boundary, and the length field; with its length in bytes (9 to 72).
#[expect(
    clippy::indexing_slicing,
    reason = "at most 63 zeros: the length field ends inside the padding"
)]
fn padding(pending_len_bytes: usize, message_len_bits: u64) -> (PaddingBytes, usize) {
    let used_in_last_block = (pending_len_bytes + 1) % SHA256_BLOCK_SIZE_BYTES;
    let zero_len_bytes = (LENGTH_FIELD_OFFSET + SHA256_BLOCK_SIZE_BYTES - used_in_last_block)
        % SHA256_BLOCK_SIZE_BYTES;
    let mut padding = [0; MAX_PADDING_LEN_BYTES];
    padding[0] = PADDING_START_BYTE;
    let length_offset = 1 + zero_len_bytes;
    let padding_len_bytes = length_offset + LENGTH_FIELD_SIZE_BYTES;
    padding[length_offset..padding_len_bytes].copy_from_slice(&message_len_bits.to_be_bytes());
    (padding, padding_len_bytes)
}

/// The longest padding: a pending block of 56 to 63 bytes needs a whole extra block.
const MAX_PADDING_LEN_BYTES: usize = SHA256_BLOCK_SIZE_BYTES + LENGTH_FIELD_SIZE_BYTES;
type PaddingBytes = [u8; MAX_PADDING_LEN_BYTES];

/// Section 6.2.2, step 4: the digest, the state words in big-endian order.
#[expect(
    clippy::indexing_slicing,
    reason = "eight words of four bytes: every index is inside"
)]
pub(crate) fn state_to_digest(state: &Sha256State) -> [u8; SHA256_DIGEST_SIZE_BYTES] {
    let mut digest = [0; SHA256_DIGEST_SIZE_BYTES];
    let mut word = 0;
    while word < STATE_WORDS {
        let first_byte = WORD_SIZE_BYTES * word;
        digest[first_byte..first_byte + WORD_SIZE_BYTES]
            .copy_from_slice(&state[word].to_be_bytes());
        word += 1;
    }
    digest
}

/// SHA-256 of the concatenation of `parts`.
pub(crate) fn sha256_of_parts(
    hashing: &mut HashEngine,
    parts: &[&[u8]],
) -> [u8; SHA256_DIGEST_SIZE_BYTES] {
    let mut stream = Sha256Stream::new();
    for part in parts {
        stream.update(hashing, part);
    }
    stream.finalize(hashing)
}

/// HMAC-SHA256 of the concatenation of `message_parts` (RFC 2104; `hmac_sha256` of the
/// BIP), under a key of at most one block given already padded with zeros to 64 bytes,
/// `key + zeros(64 - len(key))`: the BIP's keys are 16 and 64 bytes long.
pub(crate) fn hmac_sha256(
    hashing: &mut HashEngine,
    zero_padded_key: &Block,
    message_parts: &[&[u8]],
) -> [u8; SHA256_DIGEST_SIZE_BYTES] {
    let mut inner_pad = xor_with_pad(zero_padded_key, HMAC_INNER_PAD_BYTE);
    let mut inner = Sha256Stream::new();
    inner.update(hashing, &inner_pad);
    wipe(&mut inner_pad);
    for part in message_parts {
        inner.update(hashing, part);
    }
    let inner_digest = inner.finalize(hashing);
    let mut outer_pad = xor_with_pad(zero_padded_key, HMAC_OUTER_PAD_BYTE);
    let tag = sha256_of_parts(hashing, &[&outer_pad, &inner_digest]);
    wipe(&mut outer_pad);
    tag
}

/// `xor(padded_key, replicate(pad_byte, 64))`.
fn xor_with_pad(zero_padded_key: &Block, pad_byte: u8) -> Block {
    let mut padded = *zero_padded_key;
    for padded_byte in &mut padded {
        *padded_byte ^= pad_byte;
    }
    padded
}

#[cfg(test)]
pub(crate) mod tests {
    use proptest::prelude::{ProptestConfig, any, prop, proptest};
    use sha2::Digest as _;

    use super::{Sha256Stream, hmac_sha256, sha256_of_parts};
    use crate::engine::{HashEngine, Sha256Engine, Sha256EngineName};
    use crate::params::SHA256_BLOCK_SIZE_BYTES;

    /// Every engine this build and processor offer: the portable one, then the fastest
    /// when it differs.
    pub(crate) fn every_engine() -> Vec<Sha256Engine> {
        let mut engines = vec![Sha256Engine::portable()];
        if Sha256Engine::fastest() != Sha256Engine::portable() {
            engines.push(Sha256Engine::fastest());
        }
        engines
    }

    fn digest_with(engine: Sha256Engine, message: &[u8]) -> [u8; 32] {
        let mut hashing = HashEngine::new(engine);
        sha256_of_parts(&mut hashing, &[message])
    }

    fn hex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
        digits
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    /// The examples of FIPS 180-2, appendix B (one block, two blocks) and the empty
    /// message, on every engine.
    #[test]
    fn passing_fips_180_examples_on_every_engine() {
        let examples: [(&[u8], &str); 3] = [
            (
                b"abc",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
            (
                b"",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
        ];
        for engine in every_engine() {
            for (message, expected) in examples {
                assert_eq!(
                    digest_with(engine, message).to_vec(),
                    hex(expected),
                    "{}",
                    engine.name()
                );
            }
        }
    }

    /// RFC 4231, test cases 1 and 2 (keys of 20 and 4 bytes, zero-padded to a block).
    #[test]
    fn passing_hmac_rfc_4231_cases() {
        let mut first_key = [0; SHA256_BLOCK_SIZE_BYTES];
        first_key[..20].fill(0x0b);
        let mut second_key = [0; SHA256_BLOCK_SIZE_BYTES];
        second_key[..4].copy_from_slice(b"Jefe");
        let cases: [(&[u8; 64], &[u8], &str); 2] = [
            (
                &first_key,
                b"Hi There",
                "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            ),
            (
                &second_key,
                b"what do ya want for nothing?",
                "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            ),
        ];
        for engine in every_engine() {
            for (key, message, expected) in cases {
                let mut hashing = HashEngine::new(engine);
                let tag = hmac_sha256(&mut hashing, key, &[message]);
                assert_eq!(tag.to_vec(), hex(expected));
            }
        }
    }

    /// One compression per 64 bytes of padded message, counted: `ceil((len + 9) / 64)`.
    #[test]
    fn derived_compressions_are_counted_per_padded_block() {
        for message_len_bytes in 0..300 {
            let message = vec![0xA5; message_len_bytes];
            let mut hashing = HashEngine::new(Sha256Engine::portable());
            let _digest = sha256_of_parts(&mut hashing, &[&message]);
            let padded_blocks = (message_len_bytes + 9).div_ceil(SHA256_BLOCK_SIZE_BYTES);
            assert_eq!(hashing.compressions(), padded_blocks as u64);
        }
    }

    /// An empty part changes neither the digest nor the count.
    #[test]
    fn neutral_empty_parts_change_nothing() {
        let mut plain = HashEngine::new(Sha256Engine::portable());
        let mut with_empty_parts = HashEngine::new(Sha256Engine::portable());
        let expected = sha256_of_parts(&mut plain, &[b"bitcoin"]);
        let obtained = sha256_of_parts(&mut with_empty_parts, &[b"", b"bit", b"", b"coin", b""]);
        assert_eq!(obtained, expected);
        assert_eq!(with_empty_parts.compressions(), plain.compressions());
    }

    /// Resuming from the state after a whole first block gives the digest of the whole
    /// message: the cached `pk_seed` state of the tweakable hashes is sound.
    #[test]
    fn inverse_resumed_stream_equals_one_shot_digest() {
        let first_block = [0x5c; SHA256_BLOCK_SIZE_BYTES];
        let tail = b"the rest of the message, longer than nothing";
        for engine in every_engine() {
            let mut hashing = HashEngine::new(engine);
            let mut state = crate::sha256_portable::INITIAL_STATE;
            hashing.compress_block(&mut state, &first_block);
            let mut resumed = Sha256Stream::resume(state, SHA256_BLOCK_SIZE_BYTES as u64);
            resumed.update(&mut hashing, tail);
            let whole = [first_block.as_slice(), tail].concat();
            assert_eq!(resumed.finalize(&mut hashing), digest_with(engine, &whole));
        }
    }

    /// The engine on instructions that the processor running the test should give, by the detection of
    /// the standard library.
    fn engine_of_this_processor() -> Sha256EngineName {
        #[cfg(target_arch = "aarch64")]
        if std::arch::is_aarch64_feature_detected!("sha2") {
            return Sha256EngineName::ArmSha2Lanes;
        }
        #[cfg(target_arch = "x86_64")]
        if is_x86_feature_detected!("sha") && is_x86_feature_detected!("sse4.1") {
            return Sha256EngineName::X86ShaNiLanes;
        }
        #[cfg(all(feature = "x86-avx2", target_arch = "x86_64"))]
        if is_x86_feature_detected!("avx2") {
            return Sha256EngineName::X86Avx2Lanes;
        }
        Sha256EngineName::Portable
    }

    /// The fastest engine is the one on instructions wherever the processor has them, and the portable
    /// one everywhere else, or when the build asks for it.
    #[test]
    fn derived_fastest_engine_is_on_the_instructions_wherever_the_processor_has_them() {
        let expected = if cfg!(bitcoin2050_shrincs_portable) {
            Sha256EngineName::Portable
        } else {
            engine_of_this_processor()
        };
        assert_eq!(Sha256Engine::fastest().name(), expected);
    }

    /// `SHRINCS_TEST_EXPECTED_ENGINE`, when it is set, names the engine that whoever runs the tests
    /// knows this processor to have: a detection that fails would otherwise go unseen.
    #[test]
    fn breaking_an_engine_other_than_the_expected_one_is_refused() {
        if let Ok(expected) = std::env::var("SHRINCS_TEST_EXPECTED_ENGINE") {
            assert_eq!(Sha256Engine::fastest().name().to_string(), expected);
        }
    }

    /// Every length around the one- and two-block padding boundaries, and a few long ones, on every
    /// engine: our digest equals `RustCrypto`'s.
    #[test]
    fn derived_digest_matches_rustcrypto_at_every_padding_edge() {
        for length in (0..=200).chain([1000, 4096, 4097]) {
            let message: Vec<u8> = (0..length)
                .map(|position: usize| u8::try_from(position % 251).unwrap())
                .collect();
            let expected: [u8; 32] = sha2::Sha256::digest(&message).into();
            for engine in every_engine() {
                assert_eq!(digest_with(engine, &message), expected, "length {length}");
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        /// Any message cut anywhere: our digest equals `RustCrypto`'s.
        #[test]
        fn derived_digest_matches_rustcrypto_for_any_cut_message(
            message in prop::collection::vec(any::<u8>(), 0..400),
            cut in any::<prop::sample::Index>(),
        ) {
            let expected: [u8; 32] = sha2::Sha256::digest(&message).into();
            let (head, tail) = message.split_at(cut.index(message.len() + 1));
            for engine in every_engine() {
                let mut hashing = HashEngine::new(engine);
                assert_eq!(sha256_of_parts(&mut hashing, &[head, tail]), expected);
            }
        }
    }
}
