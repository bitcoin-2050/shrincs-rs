// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! A signature being written, in a fixed buffer as long as the longest signature (the
//! stateless one, 5,777 bytes): no allocation. Or computed a second time, and compared with the first.

use crate::engine::HashValue;
use crate::params::SHRINCS_SL_SIGNATURE_SIZE_BYTES;

/// A SHRINCS signature: stateful (548 to 4,615 bytes) or stateless (5,777 bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct Signature {
    bytes: [u8; SHRINCS_SL_SIGNATURE_SIZE_BYTES],
    length_bytes: usize,
}

impl Signature {
    /// The signature's bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        let (written, _) = self
            .bytes
            .split_at(self.length_bytes.min(SHRINCS_SL_SIGNATURE_SIZE_BYTES));
        written
    }
}

impl std::fmt::Debug for Signature {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "Signature({} bytes)", self.length_bytes)
    }
}

/// What receives the fields of a signature, in order.
pub(crate) trait SignatureFields {
    /// The next field.
    fn write(&mut self, bytes: &[u8]);

    /// The next fields, all hash values.
    fn write_values(&mut self, values: &[HashValue]) {
        self.write(values.as_flattened());
    }
}

/// Appends the fields of a signature.
pub(crate) struct SignatureWriter {
    signature: Signature,
}

impl SignatureWriter {
    pub(crate) fn new() -> SignatureWriter {
        SignatureWriter {
            signature: Signature {
                bytes: [0; SHRINCS_SL_SIGNATURE_SIZE_BYTES],
                length_bytes: 0,
            },
        }
    }

    pub(crate) fn finish(self) -> Signature {
        self.signature
    }
}

impl SignatureFields for SignatureWriter {
    /// Appends `bytes`. Every caller writes one signature's fields, whose sum is at most
    /// the buffer's length (the sizes of `params.rs`); beyond, the bytes would be dropped
    /// and the decoder of every verifier would refuse the result.
    fn write(&mut self, bytes: &[u8]) {
        let free_space = self
            .signature
            .bytes
            .iter_mut()
            .skip(self.signature.length_bytes);
        let mut written = 0;
        for (slot, byte) in free_space.zip(bytes) {
            *slot = *byte;
            written += 1;
        }
        self.signature.length_bytes += written;
        debug_assert_eq!(
            written,
            bytes.len(),
            "a signature never exceeds the stateless size"
        );
    }
}

/// Compares the fields of a signature computed again with those of the first one.
pub(crate) struct SignatureComparison<'signature> {
    remaining: &'signature [u8],
    has_difference: bool,
}

impl<'signature> SignatureComparison<'signature> {
    pub(crate) fn with(first: &'signature Signature) -> SignatureComparison<'signature> {
        SignatureComparison {
            remaining: first.as_bytes(),
            has_difference: false,
        }
    }

    /// The first signature is not to be given, even if it came again.
    pub(crate) fn refuse(&mut self) {
        self.has_difference = true;
    }

    /// Whether every byte of the first signature came again, and no other.
    pub(crate) fn is_the_same(&self) -> bool {
        self.remaining.is_empty() && !self.has_difference
    }
}

impl SignatureFields for SignatureComparison<'_> {
    fn write(&mut self, bytes: &[u8]) {
        match self.remaining.strip_prefix(bytes) {
            Some(remaining) => self.remaining = remaining,
            None => self.has_difference = true,
        }
    }
}
