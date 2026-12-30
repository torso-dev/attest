//! The JSON wire format (docs/attest/protocol.md). Bytes are base64url without padding; the
//! decoder also takes padded and standard base64, since Apple's APIs hand out the latter.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// The wire format version this crate writes and reads.
pub const WIRE_VERSION: u32 = 1;

/// Encodes bytes as unpadded base64url.
pub fn b64encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decodes base64url or standard base64, padded or not.
pub fn b64decode(text: &str) -> Result<Vec<u8>> {
    let normalised: String = text
        .trim()
        .trim_end_matches('=')
        .chars()
        .map(|c| match c {
            '+' => '-',
            '/' => '_',
            c => c,
        })
        .collect();
    URL_SAFE_NO_PAD
        .decode(normalised.as_bytes())
        .map_err(|_| Error::malformed("invalid base64url"))
}

/// The two platforms with hardware attestation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    /// App Attest (iOS, iPadOS, visionOS).
    Ios,
    /// Android Key Attestation.
    Android,
}

/// What a device sends once, to register its key: the attestation over the server's challenge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Attestation {
    /// The wire version, [`WIRE_VERSION`].
    pub v: u32,
    pub platform: Platform,
    /// base64url of SHA-256 over the key's uncompressed P-256 point (App Attest's key ID).
    pub key_id: String,
    /// base64url. iOS: App Attest's CBOR attestation object. Android: the certificate chain,
    /// leaf first, as concatenated DER certificates.
    pub attestation: String,
}

/// What a device sends with each request after registering: a signature by the attested key over
/// the request's client data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Assertion {
    /// The wire version, [`WIRE_VERSION`].
    pub v: u32,
    /// The registered key's ID.
    pub key_id: String,
    /// base64url. iOS: App Attest's CBOR assertion. Android: the 8-byte big-endian counter, then
    /// the DER ECDSA signature.
    pub assertion: String,
}

/// Where the key lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityLevel {
    /// Apple's Secure Enclave (every App Attest key).
    SecureEnclave,
    /// Android's Trusted Execution Environment.
    Tee,
    /// Android's StrongBox secure element.
    Strongbox,
}

/// The App Attest environment a key belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Environment {
    Production,
    Development,
}

/// Android's verified boot state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BootState {
    /// The OS is signed by the device maker's key.
    Verified,
    /// The OS is signed by a key the owner installed (GrapheneOS, CalyxOS, ...): the bootloader
    /// checked it, and `verifiedBootKey` says which key.
    SelfSigned,
    /// The bootloader is unlocked: anything may be running.
    Unverified,
    /// Verification failed.
    Failed,
}

/// How much of the boot chain an Android attestation must vouch for, weakest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[derive(Default)]
pub enum Policy {
    /// A hardware-backed key, whatever the OS. The default: every genuine device passes,
    /// including unlocked ones.
    #[default]
    Hardware,
    /// A locked bootloader running the maker's OS or an allowlisted one (GrapheneOS, ...).
    Locked,
    /// A locked bootloader running the maker's OS.
    Stock,
}

/// What the verifier learned about the device, stored with its key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Verdict {
    pub security_level: SecurityLevel,
    /// The pinned root the chain ended at.
    pub root: String,
    /// iOS: the App Attest environment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<Environment>,
    /// Android: the strongest policy this device meets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<Policy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_state: Option<BootState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_locked: Option<bool>,
    /// Hex: the verified boot key's digest (the OS signer).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_boot_key: Option<String>,
    /// The allowlisted OS `verifiedBootKey` matched, such as `GrapheneOS (Pixel 8)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known_os: Option<String>,
    /// Android: `osVersion`, such as 160000 for Android 16.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_version: Option<u64>,
    /// Android: YYYYMM.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_patch_level: Option<u64>,
    /// Android: YYYYMMDD (or YYYYMM on some devices).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor_patch_level: Option<u64>,
    /// Android: YYYYMMDD (or YYYYMM on some devices).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_patch_level: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation_version: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_mint_version: Option<u64>,
}

/// What the server stores for a device after verifying its attestation, and hands back to verify
/// each assertion. `counter` is updated after every accepted assertion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisteredKey {
    pub v: u32,
    pub key_id: String,
    pub platform: Platform,
    /// base64url of the uncompressed P-256 point.
    pub public_key: String,
    /// The last counter accepted (0 straight after registration).
    pub counter: u64,
    /// iOS: `<Team ID>.<bundle ID>`. Android: the package name.
    pub app_id: String,
    pub verdict: Verdict,
    /// iOS: Apple's receipt (base64url), for the optional fraud-metric check with Apple.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<String>,
}

/// An accepted assertion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssertionResult {
    /// The assertion's counter: store it as the key's new `counter`.
    pub counter: u64,
}
