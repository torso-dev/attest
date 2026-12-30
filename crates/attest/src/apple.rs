//! App Attest: the attestation object `DCAppAttestService.attestKey` returns, and the assertions
//! `generateAssertion` makes. The checks follow Apple's "Validating apps that connect to your
//! server", step by step.

use ciborium::Value;
use p256::ecdsa::signature::Verifier as _;
use sha2::{Digest as _, Sha256};

use crate::der;
use crate::error::{Error, ErrorCode, Result};
use crate::verifier::IosConfig;
use crate::wire::{
    AssertionResult, Environment, Platform, RegisteredKey, SecurityLevel, Verdict, WIRE_VERSION,
    b64encode,
};
use crate::x509::{self, Cert, KeyAlg, Root, oid};

const AAGUID_PRODUCTION: &[u8; 16] = b"appattest\0\0\0\0\0\0\0";
const AAGUID_DEVELOPMENT: &[u8; 16] = b"appattestdevelop";

/// The parts of `authenticatorData` App Attest uses.
struct AuthData<'a> {
    rp_id_hash: &'a [u8],
    counter: u32,
    aaguid: Option<&'a [u8]>,
    credential_id: Option<&'a [u8]>,
}

/// `attested`: whether to read the attested credential data (attestations only; assertions set
/// the flag but carry none).
fn auth_data(data: &[u8], attested: bool) -> Result<AuthData<'_>> {
    let bad = || Error::malformed("authenticator data is truncated");
    if data.len() < 37 {
        return Err(bad());
    }
    let counter = u32::from_be_bytes([data[33], data[34], data[35], data[36]]);
    let attested = attested && data[32] & 0x40 != 0;
    let (aaguid, credential_id) = if attested {
        let aaguid = data.get(37..53).ok_or_else(bad)?;
        let len = usize::from(u16::from_be_bytes([
            *data.get(53).ok_or_else(bad)?,
            *data.get(54).ok_or_else(bad)?,
        ]));
        (Some(aaguid), Some(data.get(55..55 + len).ok_or_else(bad)?))
    } else {
        (None, None)
    };
    Ok(AuthData {
        rp_id_hash: &data[0..32],
        counter,
        aaguid,
        credential_id,
    })
}

fn cbor_map(bytes: &[u8], what: &str) -> Result<Vec<(Value, Value)>> {
    match ciborium::from_reader::<Value, _>(bytes) {
        Ok(Value::Map(entries)) => Ok(entries),
        _ => Err(Error::malformed(format!("{what} is not a CBOR map"))),
    }
}

fn field<'a>(map: &'a [(Value, Value)], key: &str) -> Option<&'a Value> {
    map.iter()
        .find(|(k, _)| matches!(k, Value::Text(t) if t == key))
        .map(|(_, v)| v)
}

fn bytes_field<'a>(map: &'a [(Value, Value)], key: &str, what: &str) -> Result<&'a [u8]> {
    match field(map, key) {
        Some(Value::Bytes(b)) => Ok(b),
        _ => Err(Error::malformed(format!("{what}: missing `{key}`"))),
    }
}

/// The nonce in the credential certificate's extension 1.2.840.113635.100.8.2:
/// `SEQUENCE { [1] EXPLICIT OCTET STRING }`.
fn cert_nonce<'a>(cert: &Cert<'a>) -> Result<&'a [u8]> {
    let ext = cert
        .extension(oid::APPLE_NONCE)
        .ok_or_else(|| Error::malformed("credential certificate has no nonce extension"))?;
    let seq = der::parse_one(ext, "nonce extension")?.expect(der::SEQUENCE, "nonce extension")?;
    let mut r = seq.reader();
    while !r.is_empty() {
        let item = r.read("nonce extension")?;
        if item.class == der::Class::Context && item.tag == 1 {
            return der::parse_one(item.value, "nonce")?.octets("nonce");
        }
    }
    Err(Error::malformed("nonce extension has no nonce"))
}

#[expect(clippy::too_many_lines, reason = "Apple's numbered steps, in order")]
pub(crate) fn verify_attestation(
    config: &IosConfig,
    roots: &[Root],
    key_id: &[u8],
    attestation: &[u8],
    challenge: &[u8],
    now: i64,
) -> Result<RegisteredKey> {
    let map = cbor_map(attestation, "attestation")?;
    match field(&map, "fmt") {
        Some(Value::Text(fmt)) if fmt == "apple-appattest" => {}
        _ => {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "attestation format isn't apple-appattest",
            ));
        }
    }
    let statement = match field(&map, "attStmt") {
        Some(Value::Map(m)) => m.as_slice(),
        _ => return Err(Error::malformed("attestation has no attStmt")),
    };
    let auth_bytes = bytes_field(&map, "authData", "attestation")?;
    let x5c: Vec<&[u8]> = match field(statement, "x5c") {
        Some(Value::Array(items)) => items
            .iter()
            .map(|v| match v {
                Value::Bytes(b) => Ok(b.as_slice()),
                _ => Err(Error::malformed("x5c holds a non-certificate")),
            })
            .collect::<Result<_>>()?,
        _ => return Err(Error::malformed("attStmt has no x5c")),
    };
    let receipt = match field(statement, "receipt") {
        Some(Value::Bytes(b)) => Some(b64encode(b)),
        _ => None,
    };

    // 1. The credential certificate and Apple's intermediate, chained to the pinned root.
    if x5c.len() != 2 {
        return Err(Error::new(
            ErrorCode::UntrustedChain,
            "x5c must hold the credential certificate and one intermediate",
        ));
    }
    let chain = x5c
        .iter()
        .map(|c| Cert::parse(c))
        .collect::<Result<Vec<_>>>()?;
    let root = x509::verify_chain(&chain, roots, now, true, true)?;
    let leaf = &chain[0];

    // 2–4. nonce = SHA-256(authData ‖ SHA-256(challenge)) must be the certificate's nonce.
    let client_data_hash = Sha256::digest(challenge);
    let nonce = Sha256::new()
        .chain_update(auth_bytes)
        .chain_update(client_data_hash)
        .finalize();
    if cert_nonce(leaf)? != nonce.as_slice() {
        return Err(Error::new(
            ErrorCode::ChallengeMismatch,
            "the attestation is over a different challenge",
        ));
    }

    // 5. The key ID is SHA-256 of the credential's public key.
    if leaf.key.alg != KeyAlg::P256 || leaf.key.bits.len() != 65 {
        return Err(Error::new(
            ErrorCode::KeyNotGenerated,
            "the attested key isn't P-256",
        ));
    }
    if Sha256::digest(leaf.key.bits).as_slice() != key_id {
        return Err(Error::new(
            ErrorCode::KeyIdMismatch,
            "key ID isn't the attested public key's hash",
        ));
    }

    // 6. The RP ID hash is this app's App ID.
    let auth = auth_data(auth_bytes, true)?;
    let app_id = config.app_id();
    if auth.rp_id_hash != Sha256::digest(app_id.as_bytes()).as_slice() {
        return Err(Error::new(
            ErrorCode::WrongApp,
            format!("the attestation is for another app than {app_id}"),
        ));
    }

    // 7. A fresh key's counter is 0.
    if auth.counter != 0 {
        return Err(Error::malformed("a new key's counter must be 0"));
    }

    // 8. The environment.
    let environment = match auth.aaguid {
        Some(a) if a == AAGUID_PRODUCTION => Environment::Production,
        Some(a) if a == AAGUID_DEVELOPMENT => Environment::Development,
        _ => return Err(Error::malformed("unknown App Attest AAGUID")),
    };
    if environment == Environment::Development && !config.allow_development {
        return Err(Error::new(
            ErrorCode::DevelopmentEnvironment,
            "a development-environment key, and allowDevelopment is off",
        ));
    }

    // 9. The credential ID is the key ID.
    if auth.credential_id != Some(key_id) {
        return Err(Error::new(
            ErrorCode::KeyIdMismatch,
            "credential ID isn't the key ID",
        ));
    }

    Ok(RegisteredKey {
        v: WIRE_VERSION,
        key_id: b64encode(key_id),
        platform: Platform::Ios,
        public_key: b64encode(leaf.key.bits),
        counter: 0,
        app_id,
        verdict: Verdict {
            security_level: SecurityLevel::SecureEnclave,
            root,
            environment: Some(environment),
            level: None,
            boot_state: None,
            device_locked: None,
            verified_boot_key: None,
            known_os: None,
            os_version: None,
            os_patch_level: None,
            vendor_patch_level: None,
            boot_patch_level: None,
            attestation_version: None,
            key_mint_version: None,
        },
        receipt,
    })
}

pub(crate) fn verify_assertion(
    key: &RegisteredKey,
    public_key: &[u8],
    assertion: &[u8],
    client_data: &[u8],
) -> Result<AssertionResult> {
    let map = cbor_map(assertion, "assertion")?;
    let signature = bytes_field(&map, "signature", "assertion")?;
    let auth_bytes = bytes_field(&map, "authenticatorData", "assertion")?;
    let auth = auth_data(auth_bytes, false)?;

    // 1–3. The signature is ES256 over nonce = SHA-256(authenticatorData ‖ SHA-256(clientData)).
    let nonce = Sha256::new()
        .chain_update(auth_bytes)
        .chain_update(Sha256::digest(client_data))
        .finalize();
    let verifying = p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key)
        .map_err(|_| Error::malformed("registered public key isn't a P-256 point"))?;
    let sig = x509::ecdsa_raw(signature, 32)
        .and_then(|raw| p256::ecdsa::Signature::from_slice(&raw).ok())
        .ok_or_else(|| Error::new(ErrorCode::BadSignature, "assertion signature is malformed"))?;
    if verifying.verify(&nonce, &sig).is_err() {
        return Err(Error::new(
            ErrorCode::BadSignature,
            "assertion signature doesn't verify",
        ));
    }

    // 4. The RP ID hash is the registered app's.
    if auth.rp_id_hash != Sha256::digest(key.app_id.as_bytes()).as_slice() {
        return Err(Error::new(
            ErrorCode::WrongApp,
            "the assertion is for another app",
        ));
    }

    // 5. The counter only goes up.
    let counter = u64::from(auth.counter);
    if counter <= key.counter {
        return Err(Error::new(
            ErrorCode::CounterReplay,
            format!("counter {counter} isn't greater than {}", key.counter),
        ));
    }
    Ok(AssertionResult { counter })
}
