//! UniFFI bindings for [Torso Attest](torso_attest)'s verifier, built as WebAssembly (wasm2) for
//! `@torso/attest/server` in Node and bundled apps.
//!
//! The device side has no Rust: it is Swift and Kotlin in `@torso/attest`'s Turbo Module, since
//! App Attest and the Android Keystore are platform APIs. JSON crosses the boundary (the wire
//! format in docs/attest/protocol.md), so the TypeScript types are written once, by hand.

// UniFFI passes every argument by value.
#![allow(clippy::needless_pass_by_value)]

use std::sync::Arc;

use torso_attest::{Assertion, Attestation, RegisteredKey, Verifier};

uniffi::setup_scaffolding!("torso_attest");

// The wasm2 player needs this crate's allocator and panic hook exported from the module.
#[cfg(target_arch = "wasm32")]
extern crate uniffi_runtime_wasm as _;

/// A refused attestation or assertion, or a bad configuration. `code` is one of the stable codes
/// in docs/attest/protocol.md (`challenge_mismatch`, `counter_replay`, ...).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum AttestError {
    #[error("{message}")]
    Refused { code: String, message: String },
}

impl From<torso_attest::Error> for AttestError {
    fn from(e: torso_attest::Error) -> Self {
        Self::Refused {
            code: e.code.as_str().to_owned(),
            message: e.message,
        }
    }
}

fn parse<T: serde::de::DeserializeOwned>(json: &str, what: &str) -> Result<T, AttestError> {
    serde_json::from_str(json).map_err(|e| AttestError::Refused {
        code: torso_attest::ErrorCode::Malformed.as_str().to_owned(),
        message: format!("{what}: {e}"),
    })
}

fn to_json<T: serde::Serialize>(value: &T) -> String {
    serde_json::to_string(value).expect("wire types serialise")
}

/// A verifier for one app's configuration (the JSON in docs/attest/protocol.md).
#[derive(Debug, uniffi::Object)]
pub struct AttestVerifier {
    inner: Verifier,
}

#[uniffi::export]
impl AttestVerifier {
    #[uniffi::constructor]
    pub fn new(config_json: String) -> Result<Arc<Self>, AttestError> {
        Ok(Arc::new(Self {
            inner: Verifier::from_json(&config_json)?,
        }))
    }

    /// Verifies an attestation (its JSON) over the raw challenge bytes, at `now_seconds` since
    /// the Unix epoch. Returns the registered key's JSON, for the server to store.
    pub fn verify_attestation(
        &self,
        attestation_json: String,
        challenge: Vec<u8>,
        now_seconds: f64,
    ) -> Result<String, AttestError> {
        let attestation: Attestation = parse(&attestation_json, "attestation")?;
        if !now_seconds.is_finite() {
            return Err(AttestError::Refused {
                code: torso_attest::ErrorCode::Malformed.as_str().to_owned(),
                message: "now must be a finite number of seconds".to_owned(),
            });
        }
        #[expect(
            clippy::cast_possible_truncation,
            reason = "seconds; fractions are dropped"
        )]
        let now = now_seconds.floor() as i64;
        Ok(to_json(&self.inner.verify_attestation(
            &attestation,
            &challenge,
            now,
        )?))
    }
}

/// Verifies an assertion (its JSON) over `client_data` with a registered key (its JSON). Returns
/// `{"counter": n}`: store `n` as the key's counter.
#[uniffi::export]
pub fn verify_assertion(
    key_json: String,
    assertion_json: String,
    client_data: Vec<u8>,
) -> Result<String, AttestError> {
    let key: RegisteredKey = parse(&key_json, "registered key")?;
    let assertion: Assertion = parse(&assertion_json, "assertion")?;
    Ok(to_json(&torso_attest::verify_assertion(
        &key,
        &assertion,
        &client_data,
    )?))
}

/// The built-in allowlist of alternative operating systems' verified boot keys, as JSON
/// (`[{"key": "<hex>", "name": "GrapheneOS (Pixel 8)"}, ...]`).
#[uniffi::export]
pub fn known_os_boot_keys_json() -> String {
    to_json(&torso_attest::known_os_boot_keys())
}

/// The library version.
#[uniffi::export]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}
