// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! `shrincs_sign` (BIP 363, "SHRINCS Algorithms"), split along its two paths.
//!
//! - The stateless path ([`sign_stateless`]) can sign at any time. It gives a signature only once two
//!   computations of it agree and lead to the root that the key holds.
//! - The stateful path ([`sign_stateful`]) only takes a [`StateReservation`]. Only a record gives one
//!   (`state.rs`), after it has moved its counter forward in memory, and each one signs once: a counter
//!   cannot be passed in by hand. This crate stores nothing. A record that was not stored before the
//!   signature, or an older copy of it, gives the same leaf again, and nothing here can see it: storing
//!   first is the caller's part ("On Managing State"). Before it gives the signature, this path has it
//!   verified, from the message of the caller.

use std::fmt;

use alloc::vec::Vec;

use crate::address::AddressPrefix;
use crate::engine::{HashEngine, HashValue, Sha256Engine};
use crate::fxmss_sign::{FxmssNodes, fxmss_authentication_path, grind_counter};
use crate::hash_values::joined_values;
use crate::keys::SecretKey;
use crate::message_digest::{
    BoundMessage, Context, DigestKey, encode_leaf_position, split_stateless_digest,
    stateful_message_digest, stateful_randomizer, stateless_message_digest, stateless_randomizer,
};
use crate::params::{
    FXMSS_HEIGHT, HASH_SIZE_BYTES, MAX_CONTEXT_SIZE_BYTES, WOTS_C_CHAIN_COUNT,
    WOTS_C_CHAINS_SIZE_BYTES, is_message_too_long,
};
use crate::secret::scrub_stack;
use crate::signature::{StatefulSignature, encode_stateful};
use crate::signature_writer::{Signature, SignatureComparison, SignatureFields, SignatureWriter};
use crate::slh_dsa_sign::{WrongRoot, write_fors_and_hypertree};
use crate::state::StateReservation;
use crate::stateless_trees::{Route, TopTree};
use crate::treehash::RootAndPath;
use crate::trees::FxmssLeaf;
use crate::tweakable::TweakableHash;
use crate::verify::{Verified, VerifyError, verify_with_engine};
use crate::wots::WotsCSignature;
use crate::wots_keys::{WotsKey, wots_sign_chains};

/// Why a signature cannot be made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignError {
    /// `ContextTooLong`: the context is longer than 255 bytes.
    ContextTooLong {
        /// The context's length.
        length_bytes: usize,
    },
    /// The message is longer than `2**61 - 384` bytes.
    MessageTooLong {
        /// The message's length.
        length_bytes: u64,
    },
    /// The reservation was made for another key.
    ReservationForAnotherKey,
    /// The reserved counter is past the key's stateful budget: sign statelessly.
    StatefulBudgetSpent {
        /// The reserved counter.
        counter: u64,
    },
    /// `WotsCGrindExhausted`: no counter below `2**16` reached the constant sum, which
    /// the BIP shows practically impossible.
    WotsCGrindExhausted,
    /// The signature does not lead to the root of the key: the key has changed, or the
    /// computation went wrong. Nothing of the signature is given.
    InconsistentSecretKey,
    /// A signature without state, computed twice, did not come out the same. Nothing of it is given.
    ComputationFault,
}

impl fmt::Display for SignError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SHRINCS signing refused: ")?;
        match self {
            SignError::ContextTooLong { length_bytes } => write!(
                formatter,
                "a context has {MAX_CONTEXT_SIZE_BYTES} bytes at most, not {length_bytes}"
            ),
            SignError::MessageTooLong { length_bytes } => {
                write!(formatter, "a message of {length_bytes} bytes is too long")
            }
            SignError::ReservationForAnotherKey => {
                formatter.write_str("the reservation was made for another key")
            }
            SignError::StatefulBudgetSpent { counter } => write!(
                formatter,
                "the key has no stateful signature number {counter}: sign without state"
            ),
            SignError::WotsCGrindExhausted => {
                formatter.write_str("no counter below 65,536 gives the constant sum")
            }
            SignError::InconsistentSecretKey => formatter.write_str(
                "the secret key does not lead to its own root: it has changed, or the computation went wrong",
            ),
            SignError::ComputationFault => {
                formatter.write_str("the signature did not come out the same twice")
            }
        }
    }
}

impl std::error::Error for SignError {}

/// A key, the engine that signs with it, and the nodes that its holder keeps, if any.
#[derive(Clone, Copy)]
pub(crate) struct SigningKey<'key> {
    pub(crate) engine: Sha256Engine,
    pub(crate) secret_key: &'key SecretKey,
    pub(crate) kept_nodes: Option<&'key KeptNodes>,
}

/// The nodes of the two trees of a key. None of them is a secret.
pub(crate) struct KeptNodes {
    /// Each level of the tree at the top of the hypertree, from its leaves up to its root.
    pub(crate) top: Vec<HashValue>,
    /// `None` for a balanced tree too deep to keep: its paths are then computed for each signature.
    pub(crate) stateful: Option<FxmssNodes>,
}

/// The stateless path with the fastest engine. The signature it gives is good for the public key that this key
/// holds, [`SecretKey::public_key`]. `additional_randomness` is `opt_rand`: `None`, and the
/// same message then gives the same signature, or 16 random bytes, which make side-channel attacks
/// harder.
///
/// It computes the signature twice and compares. A computation that goes wrong once, by accident or
/// because someone disturbs the processor, can make a key inside the signature sign two values, and that
/// can be enough to forge; such a signature still verifies (BIP 363, "Computation Faults"). Only the tree
/// at the top is computed once, when its root is the one that the key says.
///
/// # Errors
///
/// [`SignError::ContextTooLong`] or [`SignError::MessageTooLong`]; [`SignError::ComputationFault`] if the
/// two signatures differ; [`SignError::InconsistentSecretKey`] if they are the same and do not lead to the
/// stateless root of the key, which has then changed.
pub fn sign_stateless(
    message: &[u8],
    context: &[u8],
    secret_key: &SecretKey,
    additional_randomness: Option<&[u8; HASH_SIZE_BYTES]>,
) -> Result<Signature, SignError> {
    let engine = Sha256Engine::fastest();
    sign_stateless_with_engine(engine, message, context, secret_key, additional_randomness)
}

/// The stateless path with a chosen engine (`slh_dsa_sign` behind the indicator byte).
///
/// # Errors
///
/// Those of [`sign_stateless`].
pub fn sign_stateless_with_engine(
    engine: Sha256Engine,
    message: &[u8],
    context: &[u8],
    secret_key: &SecretKey,
    additional_randomness: Option<&[u8; HASH_SIZE_BYTES]>,
) -> Result<Signature, SignError> {
    let signing_key = SigningKey {
        engine,
        secret_key,
        kept_nodes: None,
    };
    let signature = sign_stateless_unscrubbed(signing_key, message, context, additional_randomness);
    scrub_stack();
    signature
}

/// [`sign_stateless_with_engine`], before the stack is scrubbed.
#[inline(never)]
pub(crate) fn sign_stateless_unscrubbed(
    signing_key: SigningKey<'_>,
    message: &[u8],
    context: &[u8],
    additional_randomness: Option<&[u8; HASH_SIZE_BYTES]>,
) -> Result<Signature, SignError> {
    let SigningKey {
        engine,
        secret_key,
        kept_nodes,
    } = signing_key;
    // Lossless: no slice is longer than `u64::MAX` bytes on a supported target.
    let context = checked_inputs(message.len() as u64, context)?;
    let bound = BoundMessage::new(context, &secret_key.stateful_root, message);
    let randomness = additional_randomness.unwrap_or(&secret_key.public_seed);
    let signer = StatelessSigner {
        engine,
        secret_key,
        bound: &bound,
        randomness,
    };
    let mut first = SignatureWriter::new();
    let first_top_tree = kept_nodes.map_or(TopTree::ToCompute, |nodes| TopTree::Kept(&nodes.top));
    let top_tree = signer.write(first_top_tree, &mut first)?;
    // The top tree is right when its root is the one that the key says. Otherwise it is computed again too, unless
    // it was kept: the key was right then. The second computation tells a key that has changed from a computation
    // that went wrong.
    let has_the_root_of_the_key = top_tree.root == secret_key.stateless_root;
    if !has_the_root_of_the_key && kept_nodes.is_some() {
        return Err(SignError::InconsistentSecretKey);
    }
    let second_top_tree = if has_the_root_of_the_key {
        TopTree::Computed(&top_tree)
    } else {
        TopTree::ToCompute
    };
    let mut outcome = Ok(());
    let signature = given_only_if_it_comes_again(&first.finish(), |second| {
        outcome = signer.write(second_top_tree, second).map(|_| ());
        // Twice the same, and not the root of the key: the computation is right, and the key has changed. Nobody
        // could verify this signature with the public key that the key holds. It is refused here, before it is
        // copied into the memory of the caller.
        if second.is_the_same() && !has_the_root_of_the_key {
            outcome = Err(SignError::InconsistentSecretKey);
            second.refuse();
        }
    });
    outcome.and(signature)
}

/// The first signature, if `compute_again` gives the same.
fn given_only_if_it_comes_again(
    first: &Signature,
    compute_again: impl FnOnce(&mut SignatureComparison<'_>),
) -> Result<Signature, SignError> {
    let mut second = SignatureComparison::with(first);
    compute_again(&mut second);
    if !second.is_the_same() {
        return Err(SignError::ComputationFault);
    }
    Ok(first.clone())
}

/// What a stateless signature is made from.
#[derive(Clone, Copy)]
struct StatelessSigner<'inputs> {
    engine: Sha256Engine,
    secret_key: &'inputs SecretKey,
    bound: &'inputs BoundMessage<'inputs>,
    randomness: &'inputs [u8; HASH_SIZE_BYTES],
}

impl StatelessSigner<'_> {
    /// One computation of the whole stateless signature. Returns the top tree, for the next one.
    fn write(
        &self,
        top_tree: TopTree<'_>,
        signature: &mut impl SignatureFields,
    ) -> Result<RootAndPath, SignError> {
        let secret_key = self.secret_key;
        let mut hashes = TweakableHash::new(HashEngine::new(self.engine), &secret_key.public_seed);
        let randomizer = stateless_randomizer(
            hashes.hashing(),
            secret_key.message_seed(),
            self.randomness,
            self.bound,
        );
        let digest_key = DigestKey {
            randomizer: &randomizer,
            public_seed: &secret_key.public_seed,
            root: &secret_key.stateless_root,
        };
        let digest = stateless_message_digest(hashes.hashing(), &digest_key, self.bound);
        let route = Route {
            secret_seed: secret_key.secret_seed(),
            fields: &split_stateless_digest(&digest),
        };
        let trees = route.trees(&mut hashes, top_tree);
        signature.write(&[FXMSS_HEIGHT]);
        signature.write(&randomizer);
        write_fors_and_hypertree(&mut hashes, &route, &trees, signature)
            .map_err(|WrongRoot| SignError::ComputationFault)?;
        Ok(trees.top)
    }
}

/// The stateful path with the fastest engine, on the leaf of a reservation. Store the record that gave
/// it before you call this: nothing here can check that you did, and a leaf that signs two messages lets
/// anyone forge.
///
/// Before it gives the signature, it verifies it, as [`verify`](crate::verify()) does for anyone: with your
/// message, read again, and the public key of the reservation. If it is refused, because the key has changed or
/// the computation went wrong, the answer is [`SignError::InconsistentSecretKey`]. The signature it gives is
/// good for the public key that this key holds, [`SecretKey::public_key`].
///
/// # Errors
///
/// The [`SignError`] that says why no signature was made; the reserved counter stays
/// spent either way.
pub fn sign_stateful(
    message: &[u8],
    context: &[u8],
    secret_key: &SecretKey,
    reservation: StateReservation,
) -> Result<Signature, SignError> {
    sign_stateful_with_engine(
        Sha256Engine::fastest(),
        message,
        context,
        secret_key,
        reservation,
    )
}

/// The stateful path with a chosen engine.
///
/// # Errors
///
/// The [`SignError`] that says why no signature was made.
pub fn sign_stateful_with_engine(
    engine: Sha256Engine,
    message: &[u8],
    context: &[u8],
    secret_key: &SecretKey,
    reservation: StateReservation,
) -> Result<Signature, SignError> {
    let signing_key = SigningKey {
        engine,
        secret_key,
        kept_nodes: None,
    };
    let signature = sign_stateful_unscrubbed(signing_key, message, context, reservation);
    scrub_stack();
    signature
}

/// [`sign_stateful_with_engine`], before the stack is scrubbed.
#[inline(never)]
#[expect(
    clippy::needless_pass_by_value,
    reason = "taking the reservation by value spends it: one reservation, one signature"
)]
pub(crate) fn sign_stateful_unscrubbed(
    signing_key: SigningKey<'_>,
    message: &[u8],
    context: &[u8],
    reservation: StateReservation,
) -> Result<Signature, SignError> {
    let SigningKey {
        engine,
        secret_key,
        kept_nodes,
    } = signing_key;
    // Lossless: no slice is longer than `u64::MAX` bytes on a supported target.
    let checked_context = checked_inputs(message.len() as u64, context)?;
    // Taken apart here: the reservation is spent by this call, whatever its outcome.
    let StateReservation {
        counter,
        public_key,
    } = reservation;
    if public_key != secret_key.public_key().to_bytes() {
        return Err(SignError::ReservationForAnotherKey);
    }
    let leaf = secret_key
        .structure
        .leaf_for_counter(counter)
        .ok_or(SignError::StatefulBudgetSpent { counter })?;
    let bound = BoundMessage::new(checked_context, &secret_key.stateless_root, message);
    let mut hashes = TweakableHash::new(HashEngine::new(engine), &secret_key.public_seed);
    let nodes = kept_nodes.and_then(|nodes| nodes.stateful.as_ref());
    let signature = write_stateful(&mut hashes, secret_key, leaf, &bound, nodes)?;
    given_only_if_verified(signature, |bytes| {
        verify_with_engine(engine, message, bytes, context, &public_key)
    })
}

/// The signature, if `verify` accepts it. All of it is computed again from what the caller gave: what the signer
/// computed, the digest of the message first, may be what went wrong. One computation is enough: the leaf signs one
/// digest, right or wrong, and no other tree signs above it.
fn given_only_if_verified(
    signature: Signature,
    verify: impl FnOnce(&[u8]) -> Result<Verified, VerifyError>,
) -> Result<Signature, SignError> {
    match verify(signature.as_bytes()) {
        Ok(_verified) => Ok(signature),
        Err(_refusal) => Err(SignError::InconsistentSecretKey),
    }
}

/// The stateful signature of `leaf` under `secret_key`'s own tree, not verified yet.
fn write_stateful(
    hashes: &mut TweakableHash,
    secret_key: &SecretKey,
    leaf: FxmssLeaf,
    message: &BoundMessage<'_>,
    nodes: Option<&FxmssNodes>,
) -> Result<Signature, SignError> {
    let leaf_depth = FXMSS_HEIGHT - leaf.height;
    let mut path = [[0; HASH_SIZE_BYTES]; FXMSS_HEIGHT as usize];
    let (path, _) = path.split_at_mut(usize::from(leaf_depth));
    if let Some(nodes) = nodes {
        nodes.path(leaf, path);
    } else {
        let structure = secret_key.structure;
        fxmss_authentication_path(hashes, secret_key.secret_seed(), structure, leaf, path);
    }
    StatefulSigner::from_key(secret_key).sign(hashes, leaf, message, path)
}

/// What the stateful path signs with: the seeds, the root, and the structure bytes the
/// WOTS+C `PRF` binds.
struct StatefulSigner<'key> {
    secret_seed: &'key HashValue,
    message_seed: &'key HashValue,
    public_seed: &'key HashValue,
    stateful_root: &'key HashValue,
    structure_bytes: [u8; 2],
}

impl StatefulSigner<'_> {
    fn from_key(secret_key: &SecretKey) -> StatefulSigner<'_> {
        StatefulSigner {
            secret_seed: secret_key.secret_seed(),
            message_seed: secret_key.message_seed(),
            public_seed: &secret_key.public_seed,
            stateful_root: &secret_key.stateful_root,
            structure_bytes: secret_key.structure.to_bytes(),
        }
    }

    /// The signature of `message` by `leaf`, whose authentication path is `path`. Nothing here says that it is good.
    fn sign(
        &self,
        hashes: &mut TweakableHash,
        leaf: FxmssLeaf,
        message: &BoundMessage<'_>,
        path: &[HashValue],
    ) -> Result<Signature, SignError> {
        let leaf_position = encode_leaf_position(leaf.height, leaf.index);
        let randomizer = stateful_randomizer(
            hashes.hashing(),
            self.message_seed,
            self.public_seed,
            &leaf_position,
            message,
        );
        let digest_key = DigestKey {
            randomizer: &randomizer,
            public_seed: self.public_seed,
            root: self.stateful_root,
        };
        let digest =
            stateful_message_digest(hashes.hashing(), &digest_key, &leaf_position, message);
        let leaf_prefix = AddressPrefix {
            height: leaf.height,
            index: u64::from(leaf.index),
        };
        let (counter, indexes) =
            grind_counter(hashes, &digest, leaf_prefix).ok_or(SignError::WotsCGrindExhausted)?;
        let key = WotsKey::FxmssLeaf {
            leaf: leaf_prefix,
            structure: self.structure_bytes,
        };
        let mut chain_values = [[0; HASH_SIZE_BYTES]; WOTS_C_CHAIN_COUNT];
        wots_sign_chains(hashes, self.secret_seed, key, &indexes, &mut chain_values);
        let chain_bytes: [u8; WOTS_C_CHAINS_SIZE_BYTES] = joined_values(&chain_values);
        Ok(encode_stateful(&StatefulSignature {
            leaf,
            randomizer: &randomizer,
            wots: WotsCSignature {
                counter,
                chain_values: &chain_bytes,
            },
            authentication_path: path.as_flattened(),
        }))
    }
}

/// The checks both paths make first: the message's and the context's lengths.
fn checked_inputs(message_length_bytes: u64, context: &[u8]) -> Result<Context<'_>, SignError> {
    if is_message_too_long(message_length_bytes) {
        return Err(SignError::MessageTooLong {
            length_bytes: message_length_bytes,
        });
    }
    Context::new(context).ok_or(SignError::ContextTooLong {
        length_bytes: context.len(),
    })
}

/// One computation of a stateless signature, for the tests that compare two of them.
#[cfg(test)]
fn write_stateless(
    engine: Sha256Engine,
    secret_key: &SecretKey,
    bound: &BoundMessage<'_>,
    randomness: &[u8; HASH_SIZE_BYTES],
    signature: &mut impl SignatureFields,
) {
    let signer = StatelessSigner {
        engine,
        secret_key,
        bound,
        randomness,
    };
    signer.write(TopTree::ToCompute, signature).unwrap();
}

#[cfg(test)]
mod tests {
    use super::{
        SignError, checked_inputs, given_only_if_it_comes_again, given_only_if_verified,
        sign_stateful, sign_stateless, write_stateless,
    };
    use crate::engine::Sha256Engine;
    use crate::keys::{FxmssStructure, SecretKey, TreeShape, generate_keys};
    use crate::message_digest::{BoundMessage, Context};
    use crate::params::FXMSS_HEIGHT;
    use crate::signature_writer::{SignatureComparison, SignatureFields, SignatureWriter};
    use crate::state::StateRecord;
    use crate::verify::{VerifyError, verify};

    /// Before a stateful signature is given, it is verified once, whole: what the BIP counts for `H_msg_sf` (2 blocks,
    /// then 2), then `H_grind`, 240 chain steps, `T_sf` (9 blocks) and one `H` per level, and the block of `pk_seed`.
    #[test]
    fn derived_the_check_of_the_signer_costs_one_verification() {
        const DIGEST_BLOCKS: u64 = 2 + 2;
        const PUBLIC_SEED_BLOCK: u64 = 1;
        let structure = FxmssStructure::new(TreeShape::Unbalanced, 5).unwrap();
        let secret_key = generate_keys(&[0x2a; 48], structure);
        let public_key = secret_key.public_key().to_bytes();
        let mut record = StateRecord::new(&secret_key).unwrap();
        for counter in 0..structure.signature_budget() {
            let reservation = record.reserve(&secret_key).unwrap();
            let signature = sign_stateful(b"", b"", &secret_key, reservation).unwrap();
            let mut compressions = 0;
            let given = given_only_if_verified(signature, |bytes| {
                let verified = verify(b"", bytes, b"", &public_key)?;
                compressions = verified.compressions;
                Ok(verified)
            });
            assert!(given.is_ok(), "counter {counter}");
            let leaf_depth =
                u64::from(FXMSS_HEIGHT - structure.leaf_for_counter(counter).unwrap().height);
            assert_eq!(
                compressions,
                250 + leaf_depth + DIGEST_BLOCKS + PUBLIC_SEED_BLOCK
            );
        }
    }

    /// The signature is judged for the message, the context and the public key of the caller, and for no digest that was
    /// kept: with another one of these, it is not given. This stands for a message that was hashed wrong;
    /// `tests/one_wrong_bit.py` makes every hash wrong in turn.
    #[test]
    fn breaking_a_stateful_signature_of_another_message_is_not_given() {
        let structure = FxmssStructure::new(TreeShape::Unbalanced, 2).unwrap();
        let secret_key = generate_keys(&[0x2a; 48], structure);
        let public_key = secret_key.public_key().to_bytes();
        let another_public_key = generate_keys(&[0x2b; 48], structure)
            .public_key()
            .to_bytes();
        let reservation = StateRecord::new(&secret_key)
            .unwrap()
            .reserve(&secret_key)
            .unwrap();
        let signature = sign_stateful(b"a message", b"ctx", &secret_key, reservation).unwrap();
        let given_for = |message: &[u8], context: &[u8], judging_key: &[u8]| {
            given_only_if_verified(signature.clone(), |bytes| {
                verify(message, bytes, context, judging_key)
            })
        };
        assert_eq!(
            given_for(b"a message", b"ctx", &public_key).as_ref(),
            Ok(&signature)
        );
        let refused = Err(SignError::InconsistentSecretKey);
        assert_eq!(given_for(b"b message", b"ctx", &public_key), refused);
        assert_eq!(given_for(b"a message", b"cty", &public_key), refused);
        assert_eq!(
            given_for(b"a message", b"ctx", &another_public_key),
            refused
        );
    }

    /// 2^61 - 384 bytes, the number of the BIP written out, then one more: the refusal says the length that was given.
    #[test]
    fn breaking_a_message_one_byte_too_long_is_refused() {
        const LONGEST_MESSAGE_BYTES: u64 = 2_305_843_009_213_693_568;
        assert!(checked_inputs(LONGEST_MESSAGE_BYTES, b"ctx").is_ok());
        let length_bytes = LONGEST_MESSAGE_BYTES + 1;
        assert_eq!(
            checked_inputs(length_bytes, b"ctx"),
            Err(SignError::MessageTooLong { length_bytes })
        );
    }

    /// All 16 bytes of the stateless root count, one at a time. The signer refuses such a key once it has computed
    /// twice: one computation makes the signature that the verifier must refuse.
    #[test]
    fn breaking_a_stateless_root_that_differs_in_any_byte_is_refused() {
        const STATELESS_ROOT_OFFSET: usize = 48;
        let structure = FxmssStructure::new(TreeShape::Unbalanced, 1).unwrap();
        let key_bytes = generate_keys(&[0x2a; 48], structure).to_bytes();
        for position in 0..16 {
            let mut changed_bytes = key_bytes;
            changed_bytes[STATELESS_ROOT_OFFSET + position] ^= 1;
            let changed_key = SecretKey::from_bytes(&changed_bytes).unwrap();
            let context = Context::new(b"").unwrap();
            let bound = BoundMessage::new(context, &changed_key.stateful_root, b"");
            let mut signature = SignatureWriter::new();
            write_stateless(
                Sha256Engine::fastest(),
                &changed_key,
                &bound,
                &changed_key.public_seed,
                &mut signature,
            );
            let public_key = changed_key.public_key().to_bytes();
            assert_eq!(
                verify(b"", signature.finish().as_bytes(), b"", &public_key),
                Err(VerifyError::StatelessRootMismatch),
                "byte {position}"
            );
        }
    }

    /// The first signature is given when the second computation is the same, and not when the message,
    /// the end or the length of the second one is another: this stands for a computation that went
    /// wrong once.
    #[test]
    fn breaking_a_signature_that_does_not_come_again_is_not_given() {
        let structure = FxmssStructure::new(TreeShape::Unbalanced, 1).unwrap();
        let secret_key = generate_keys(&[0x2a; 48], structure);
        let engine = Sha256Engine::fastest();
        let compute = |message: &[u8], signature: &mut SignatureComparison<'_>| {
            let bound = BoundMessage::new(
                Context::new(b"").unwrap(),
                &secret_key.stateful_root,
                message,
            );
            write_stateless(
                engine,
                &secret_key,
                &bound,
                &secret_key.public_seed,
                signature,
            );
        };
        let first = sign_stateless(b"a message", b"", &secret_key, None).unwrap();
        let given = given_only_if_it_comes_again(&first, |second| compute(b"a message", second));
        assert_eq!(given.as_ref(), Ok(&first));

        let refused = Err(SignError::ComputationFault);
        let other_message =
            given_only_if_it_comes_again(&first, |second| compute(b"b message", second));
        assert_eq!(other_message, refused);
        let nothing = given_only_if_it_comes_again(&first, |_second| {});
        assert_eq!(nothing, refused);
        let one_byte_more = given_only_if_it_comes_again(&first, |second| {
            compute(b"a message", second);
            second.write(&[0]);
        });
        assert_eq!(one_byte_more, refused);
    }
}
