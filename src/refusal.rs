// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! What a refusal means, for the person who verifies.

use crate::verify::VerifyError;

impl VerifyError {
    /// What the refusal means, in words. The error itself says at which step the signature failed, which tells
    /// nothing to whoever checks a file: a changed byte, another key and another context all end there.
    #[must_use]
    pub const fn explanation(&self) -> &'static str {
        match self {
            VerifyError::WotsCCounterRejected { .. }
            | VerifyError::StatefulRootMismatch
            | VerifyError::StatelessRootMismatch => {
                "this signature is not that of this message, in this context, by this key"
            }
            VerifyError::Malformed(_) => {
                "this is not a whole signature: it was cut, damaged, or is something else"
            }
            VerifyError::PublicKeyLength { .. } => "this is not a public key: one has 48 bytes",
            VerifyError::ContextTooLong { .. } => "the context is longer than 255 bytes",
            VerifyError::MessageTooLong { .. } => "the message is too long to be signed",
        }
    }
}
