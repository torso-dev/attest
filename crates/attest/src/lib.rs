//! Torso Attest: proof that a request comes from a genuine copy of an app on real hardware.
//!
//! A device makes a hardware-bound P-256 key and has the platform attest it over a one-time
//! challenge from the server: App Attest on iOS, Android Key Attestation on Android. The server
//! checks that attestation once with [`Verifier::verify_attestation`] and stores the
//! [`RegisteredKey`] it returns. After that, the device signs each request with the key, and
//! [`verify_assertion`] checks the signature and its counter cheaply against the stored key.
//!
//! Everything is an input: the time, the challenge, the roots (pinned by default) and Google's
//! revocation list. The verifier makes no network calls and keeps no state, so it runs the same
//! in a server, a Worker or WebAssembly.
//!
//! The wire format is in docs/attest/protocol.md; platform details, including how GrapheneOS and
//! other alternative operating systems are handled, are in docs/attest/platforms.md.

// Product names (GrapheneOS, StrongBox, KeyMint) read as identifiers to `doc_markdown`.
#![allow(clippy::doc_markdown)]

mod android;
mod apple;
mod der;
mod error;
mod revocation;
mod roots;
mod verifier;
mod wire;
mod x509;

pub use android::{ANDROID_ASSERTION_DOMAIN, android_assertion_message};
pub use error::{Error, ErrorCode, Result};
pub use revocation::RevocationList;
pub use roots::{
    APPLE_APP_ATTESTATION_ROOT_CA, BootKey, GOOGLE_HARDWARE_ATTESTATION_ROOT_RSA,
    GOOGLE_KEY_ATTESTATION_CA1, GRAPHENEOS_BOOT_KEYS, known_os_boot_keys,
};
pub use verifier::{AndroidConfig, Config, IosConfig, RootsConfig, Verifier, verify_assertion};
pub use wire::{
    Assertion, AssertionResult, Attestation, BootState, Environment, Platform, Policy,
    RegisteredKey, SecurityLevel, Verdict, WIRE_VERSION, b64decode, b64encode,
};
