// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: MIT

//! The crate behind a line protocol: a request on standard input, an answer on standard output. Another
//! implementation that speaks the same protocol can be compared with it answer for answer: the C library
//! `bitcoin2050-shrincs` does. The programs that compare are in `tests/differential`.
//!
//! ```text
//! shrincs-verify <engine> <message> <signature> <context> <public key>
//!     ok stateful <leaf height> <compressions> | ok stateless <compressions>
//! shrincs-keygen <engine> <seed> <structure>              ok <secret key> <public key> <compressions>
//! shrincs-sign-stateless <engine> <message> <context> <secret key> <randomness|->      ok <signature>
//! shrincs-sign-stateful <engine> <message> <context> <secret key> <counter> <public key>   ok <signature>
//! shrincs-secret-key-consistent <engine> <secret key>      ok 1 | ok 0
//! shrincs-public-key <secret key>                          ok <public key>
//! shrincs-state-create <engine> <secret key>               ok <record>
//! shrincs-state-reserve <record> <secret key>              ok <record> <counter>
//! ```
//!
//! Engines: `portable`, `arm` or `x86` (refused with `error engine-unavailable` when this build does not
//! have it). Bytes are hexadecimal, `-` is no byte. A refusal is `error <name>` with its values.

mod refusals;

use std::error::Error;
use std::fmt::Write as _;
use std::io::{self, BufRead as _, Write as _};

use bitcoin2050_shrincs::{
    FxmssStructure, STATE_RECORD_SIZE_BYTES, SecretKey, Sha256Engine, Sha256EngineName,
    SignatureKind, StateRecord, StateReservation, generate_keys_counting,
    sign_stateful_with_engine, sign_stateless_with_engine, verify_with_engine,
};
use refusals::Refusal;
use sha2::{Digest as _, Sha256};

/// The first bytes of a state record.
const RECORD_MAGIC: &[u8] = b"SHRSTAT1";

type Answer = Result<String, Refusal>;

fn main() -> Result<(), Box<dyn Error>> {
    let mut output = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let line = line?;
        let fields: Vec<&str> = line.split(' ').collect();
        match answer(&fields) {
            Ok(text) => writeln!(output, "ok {text}")?,
            Err(Refusal(text)) => writeln!(output, "error {text}")?,
        }
        output.flush()?;
    }
    Ok(())
}

fn answer(fields: &[&str]) -> Answer {
    match fields {
        [
            "shrincs-verify",
            engine,
            message,
            signature,
            context,
            public_key,
        ] => verify(engine, message, signature, context, public_key),
        ["shrincs-keygen", engine, seed, structure] => generate_keys(engine, seed, structure),
        [
            "shrincs-sign-stateless",
            engine,
            message,
            context,
            secret_key,
            randomness,
        ] => sign_stateless(engine, message, context, secret_key, randomness),
        [
            "shrincs-sign-stateful",
            engine,
            message,
            context,
            secret_key,
            counter,
            public_key,
        ] => {
            let secret_key = SecretKey::from_bytes(&bytes(secret_key)?)?;
            let reservation = reservation_at(&secret_key, &bytes(public_key)?, counter)?;
            sign_stateful(engine, message, context, &secret_key, reservation)
        }
        ["shrincs-secret-key-consistent", engine, secret_key] => {
            let engine = engine_named(engine)?;
            let secret_key = SecretKey::from_bytes(&bytes(secret_key)?)?;
            Ok(u8::from(secret_key.is_consistent(engine)).to_string())
        }
        ["shrincs-public-key", secret_key] => {
            let secret_key = SecretKey::from_bytes(&bytes(secret_key)?)?;
            Ok(hexadecimal(&secret_key.public_key().to_bytes()))
        }
        ["shrincs-state-create", engine, secret_key] => {
            let engine = engine_named(engine)?;
            let secret_key = SecretKey::from_bytes(&bytes(secret_key)?)?;
            let record = StateRecord::new_with_engine(engine, &secret_key)?;
            Ok(hexadecimal(&record.to_bytes()))
        }
        ["shrincs-state-reserve", record, secret_key] => {
            let mut record = StateRecord::from_bytes(array(record)?);
            let secret_key = SecretKey::from_bytes(&bytes(secret_key)?)?;
            let reservation = record.reserve(&secret_key)?;
            Ok(format!(
                "{} {}",
                hexadecimal(&record.to_bytes()),
                reservation.counter()
            ))
        }
        _ => Err(Refusal::bad_request("unknown-command")),
    }
}

fn verify(engine: &str, message: &str, signature: &str, context: &str, public_key: &str) -> Answer {
    let verified = verify_with_engine(
        engine_named(engine)?,
        &bytes(message)?,
        &bytes(signature)?,
        &bytes(context)?,
        &bytes(public_key)?,
    )?;
    Ok(match verified.kind {
        SignatureKind::Stateful { leaf_height } => {
            format!("stateful {leaf_height} {}", verified.compressions)
        }
        SignatureKind::Stateless => format!("stateless {}", verified.compressions),
    })
}

fn generate_keys(engine: &str, seed: &str, structure: &str) -> Answer {
    let engine = engine_named(engine)?;
    let seed = array(seed)?;
    let structure = FxmssStructure::from_bytes(array(structure)?)?;
    let (secret_key, compressions) = generate_keys_counting(engine, &seed, structure);
    Ok(format!(
        "{} {} {compressions}",
        hexadecimal(&secret_key.to_bytes()),
        hexadecimal(&secret_key.public_key().to_bytes())
    ))
}

fn sign_stateless(
    engine: &str,
    message: &str,
    context: &str,
    secret_key: &str,
    randomness: &str,
) -> Answer {
    let engine = engine_named(engine)?;
    let (message, context) = (bytes(message)?, bytes(context)?);
    let secret_key = SecretKey::from_bytes(&bytes(secret_key)?)?;
    let randomness = match randomness {
        "-" => None,
        given => Some(array(given)?),
    };
    let signature =
        sign_stateless_with_engine(engine, &message, &context, &secret_key, randomness.as_ref())?;
    Ok(hexadecimal(signature.as_bytes()))
}

fn sign_stateful(
    engine: &str,
    message: &str,
    context: &str,
    secret_key: &SecretKey,
    reservation: StateReservation,
) -> Answer {
    let signature = sign_stateful_with_engine(
        engine_named(engine)?,
        &bytes(message)?,
        &bytes(context)?,
        secret_key,
        reservation,
    )?;
    Ok(hexadecimal(signature.as_bytes()))
}

/// The reservation of a counter, from a record written for it: a comparison signs at the counters it is
/// asked for. A signer never does this: it would use a leaf twice.
fn reservation_at(
    secret_key: &SecretKey,
    public_key: &[u8],
    counter: &str,
) -> Result<StateReservation, Refusal> {
    let counter: u64 = counter
        .parse()
        .map_err(|_| Refusal::bad_request("decimal-field"))?;
    let mut record = [RECORD_MAGIC, public_key, &counter.to_be_bytes()].concat();
    let checksum = Sha256::digest(&record);
    record.extend_from_slice(&checksum);
    let record: [u8; STATE_RECORD_SIZE_BYTES] = record
        .try_into()
        .map_err(|_| Refusal::bad_request("field-length"))?;
    Ok(StateRecord::from_bytes(record).reserve(secret_key)?)
}

fn engine_named(name: &str) -> Result<Sha256Engine, Refusal> {
    let wanted = match name {
        "portable" => return Ok(Sha256Engine::portable()),
        "arm" => Sha256EngineName::ArmSha2Lanes,
        "x86" => Sha256EngineName::X86ShaNiLanes,
        "avx2" => Sha256EngineName::X86Avx2Lanes,
        _ => return Err(Refusal::bad_request("engine-name")),
    };
    let fastest = Sha256Engine::fastest();
    if fastest.name() == wanted {
        Ok(fastest)
    } else {
        Err(Refusal("engine-unavailable".to_owned()))
    }
}

fn bytes(field: &str) -> Result<Vec<u8>, Refusal> {
    if field == "-" {
        return Ok(Vec::new());
    }
    let (pairs, []) = field.as_bytes().as_chunks::<2>() else {
        return Err(Refusal::bad_request("hexadecimal-field"));
    };
    pairs
        .iter()
        .map(|pair| {
            std::str::from_utf8(pair)
                .ok()
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
                .ok_or_else(|| Refusal::bad_request("hexadecimal-field"))
        })
        .collect()
}

fn array<const LENGTH: usize>(field: &str) -> Result<[u8; LENGTH], Refusal> {
    bytes(field)?
        .try_into()
        .map_err(|_| Refusal::bad_request("field-length"))
}

fn hexadecimal(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        // Writing into a String cannot fail.
        let _infallible = write!(text, "{byte:02x}");
        text
    })
}
