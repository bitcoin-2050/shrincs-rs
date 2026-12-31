// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The refusals of the crate as the text of an answer: a name, then its values. The text is the same in
//! every implementation, so that a comparison sees a refusal that has another cause.

use bitcoin2050_shrincs::{KeyError, SignError, SignatureDecodeError, StateError, VerifyError};

/// A request that cannot be read, or a refusal of the crate.
pub(crate) struct Refusal(pub(crate) String);

impl Refusal {
    pub(crate) fn bad_request(reason: &str) -> Refusal {
        Refusal(format!("oracle-bad-request {reason}"))
    }
}

impl From<KeyError> for Refusal {
    fn from(error: KeyError) -> Refusal {
        Refusal(match error {
            KeyError::InvalidFxmssStructure { shape_byte, depth } => {
                format!("invalid-fxmss-structure shape_byte={shape_byte} depth={depth}")
            }
            KeyError::SecretKeyLength { length_bytes } => {
                format!("secret-key-length length_bytes={length_bytes}")
            }
            KeyError::Inconsistent => "inconsistent-secret-key".to_owned(),
        })
    }
}

impl From<SignError> for Refusal {
    fn from(error: SignError) -> Refusal {
        Refusal(match error {
            SignError::ContextTooLong { length_bytes } => {
                format!("sign-context-too-long length_bytes={length_bytes}")
            }
            SignError::MessageTooLong { length_bytes } => {
                format!("sign-message-too-long length_bytes={length_bytes}")
            }
            SignError::ReservationForAnotherKey => "reservation-for-another-key".to_owned(),
            SignError::StatefulBudgetSpent { counter } => {
                format!("stateful-budget-spent counter={counter}")
            }
            SignError::WotsCGrindExhausted => "wots-c-grind-exhausted".to_owned(),
            SignError::InconsistentSecretKey => "inconsistent-secret-key".to_owned(),
            SignError::ComputationFault => "computation-fault".to_owned(),
        })
    }
}

impl From<StateError> for Refusal {
    fn from(error: StateError) -> Refusal {
        Refusal(match error {
            StateError::Corrupt => "state-corrupt".to_owned(),
            StateError::AnotherKey => "state-another-key".to_owned(),
            StateError::Exhausted { budget } => format!("state-exhausted budget={budget}"),
        })
    }
}

impl From<VerifyError> for Refusal {
    fn from(error: VerifyError) -> Refusal {
        Refusal(match error {
            VerifyError::MessageTooLong { length_bytes } => {
                format!("message-too-long length_bytes={length_bytes}")
            }
            VerifyError::ContextTooLong { length_bytes } => {
                format!("context-too-long length_bytes={length_bytes}")
            }
            VerifyError::PublicKeyLength { length_bytes } => {
                format!("public-key-length length_bytes={length_bytes}")
            }
            VerifyError::Malformed(cause) => malformed_text(cause),
            VerifyError::WotsCCounterRejected { counter } => {
                format!("wots-c-counter-rejected counter={counter}")
            }
            VerifyError::StatefulRootMismatch => "stateful-root-mismatch".to_owned(),
            VerifyError::StatelessRootMismatch => "stateless-root-mismatch".to_owned(),
        })
    }
}

fn malformed_text(cause: SignatureDecodeError) -> String {
    match cause {
        SignatureDecodeError::Empty => "malformed-empty".to_owned(),
        SignatureDecodeError::StatelessLength { length_bytes } => {
            format!("malformed-stateless-length length_bytes={length_bytes}")
        }
        SignatureDecodeError::StatefulLengthOutOfRange { length_bytes } => {
            format!("malformed-stateful-length-out-of-range length_bytes={length_bytes}")
        }
        SignatureDecodeError::LeafIndexOutOfRange {
            leaf_depth,
            leaf_index,
        } => format!(
            "malformed-leaf-index-out-of-range leaf_depth={leaf_depth} leaf_index={leaf_index}"
        ),
        SignatureDecodeError::StatefulLengthMismatch {
            length_bytes,
            expected_length_bytes,
        } => format!(
            "malformed-stateful-length-mismatch length_bytes={length_bytes} \
             expected_length_bytes={expected_length_bytes}"
        ),
    }
}
