//! The verifier: configuration in, verdicts out.

use std::collections::HashMap;

use serde::Deserialize;

use crate::android::{self, Prepared};
use crate::apple;
use crate::error::{Error, ErrorCode, Result};
use crate::revocation::RevocationList;
use crate::roots::{self, BootKey, normalise_hex};
use crate::wire::{
    Assertion, AssertionResult, Attestation, Platform, Policy, RegisteredKey, WIRE_VERSION,
    b64decode,
};
use crate::x509::{self, Cert, Root};

/// What the verifier accepts. Deserialises from the JSON in docs/attest/protocol.md.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Config {
    /// App Attest. Without it, iOS attestations fail with `platform_not_configured`.
    #[serde(default)]
    pub ios: Option<IosConfig>,
    /// Android Key Attestation. Without it, Android attestations fail with
    /// `platform_not_configured`.
    #[serde(default)]
    pub android: Option<AndroidConfig>,
    /// Trust anchors other than the pinned ones (tests, or a root rotation before a release).
    #[serde(default)]
    pub roots: RootsConfig,
}

/// The iOS app.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IosConfig {
    /// The 10-character Apple Developer Team ID.
    pub team_id: String,
    /// The app's bundle ID.
    pub bundle_id: String,
    /// Accept keys from App Attest's development environment (debug builds with the
    /// `development` entitlement). Off by default: production servers should refuse them.
    #[serde(default)]
    pub allow_development: bool,
}

impl IosConfig {
    /// `<Team ID>.<bundle ID>`, which App Attest hashes into the RP ID.
    pub fn app_id(&self) -> String {
        format!("{}.{}", self.team_id, self.bundle_id)
    }
}

/// The Android app and the policy for its devices.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AndroidConfig {
    /// The application ID (package name).
    pub package_name: String,
    /// SHA-256 digests of the app's signing certificates: hex (colons allowed, as `keytool` and
    /// `apksigner` print them) or base64. With Play App Signing, this is Play's app signing key,
    /// not the upload key. Every certificate the device reports must be listed here.
    pub signing_cert_digests: Vec<String>,
    /// The weakest boot state accepted. Default `hardware`: any genuine device.
    #[serde(default)]
    pub policy: Policy,
    /// Verified boot keys of other operating systems the `locked` policy accepts, on top of the
    /// built-in list.
    #[serde(default)]
    pub boot_keys: Vec<BootKey>,
    /// Whether the built-in list (GrapheneOS's published keys) counts. Default true.
    #[serde(default = "yes")]
    pub known_os_boot_keys: bool,
    /// The oldest OS security patch level accepted, as YYYYMM. Default: any.
    #[serde(default)]
    pub min_os_patch_level: Option<u64>,
    /// Accept chains with expired certificates. Off by default, as Google advises: remotely
    /// provisioned certificates last days and expiry is what retires them. Factory-provisioned
    /// batch certificates from 2016 expired in May 2026, though, so devices still using them
    /// (older Pixels, many other makers' phones) fail unless this is on. Revocation is still
    /// checked when a list is given.
    #[serde(default)]
    pub allow_expired_chain: bool,
    /// Google's certificate status list, as fetched from
    /// <https://android.googleapis.com/attestation/status>. Default: none (no revocation check).
    #[serde(default)]
    pub revocations: Option<RevocationList>,
}

fn yes() -> bool {
    true
}

/// Trust anchors, each a PEM certificate or base64 DER. Given, a list replaces that platform's
/// pinned roots.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RootsConfig {
    #[serde(default)]
    pub apple: Option<Vec<String>>,
    #[serde(default)]
    pub android: Option<Vec<String>>,
}

/// Verifies attestations and assertions. Build one per app configuration and reuse it: it holds
/// no per-device state, so it is safe to share.
#[derive(Debug, Clone)]
pub struct Verifier {
    ios: Option<IosConfig>,
    android: Option<Prepared>,
    apple_roots: Vec<Root>,
    android_roots: Vec<Root>,
}

impl Verifier {
    pub fn new(config: Config) -> Result<Self> {
        let apple_roots = custom_roots(config.roots.apple.as_deref(), "apple")?
            .unwrap_or_else(roots::apple_defaults);
        let android_roots = custom_roots(config.roots.android.as_deref(), "android")?
            .unwrap_or_else(roots::android_defaults);
        let android = config.android.map(prepare_android).transpose()?;
        if let Some(ios) = &config.ios
            && (ios.team_id.is_empty() || ios.bundle_id.is_empty())
        {
            return Err(Error::new(
                ErrorCode::InvalidConfig,
                "ios needs teamId and bundleId",
            ));
        }
        Ok(Self {
            ios: config.ios,
            android,
            apple_roots,
            android_roots,
        })
    }

    /// Parses the configuration's JSON and builds the verifier.
    pub fn from_json(json: &str) -> Result<Self> {
        let config: Config = serde_json::from_str(json)
            .map_err(|e| Error::new(ErrorCode::InvalidConfig, format!("configuration: {e}")))?;
        Self::new(config)
    }

    /// Verifies a device's attestation over `challenge` (the raw bytes the server issued) at
    /// `now` (seconds since the Unix epoch). On success, store the returned key against the
    /// device; the challenge must not be accepted again.
    pub fn verify_attestation(
        &self,
        attestation: &Attestation,
        challenge: &[u8],
        now: i64,
    ) -> Result<RegisteredKey> {
        if attestation.v != WIRE_VERSION {
            return Err(Error::new(
                ErrorCode::Unsupported,
                format!("wire version {} isn't supported", attestation.v),
            ));
        }
        if challenge.is_empty() {
            return Err(Error::malformed("the challenge is empty"));
        }
        let key_id = b64decode(&attestation.key_id)?;
        if key_id.len() != 32 {
            return Err(Error::malformed("a key ID is 32 bytes"));
        }
        let blob = b64decode(&attestation.attestation)?;
        match attestation.platform {
            Platform::Ios => {
                let config = self.ios.as_ref().ok_or_else(|| {
                    Error::new(ErrorCode::PlatformNotConfigured, "no ios configuration")
                })?;
                apple::verify_attestation(config, &self.apple_roots, &key_id, &blob, challenge, now)
            }
            Platform::Android => {
                let prepared = self.android.as_ref().ok_or_else(|| {
                    Error::new(ErrorCode::PlatformNotConfigured, "no android configuration")
                })?;
                android::verify_attestation(
                    prepared,
                    &self.android_roots,
                    &key_id,
                    &blob,
                    challenge,
                    now,
                )
            }
        }
    }

    /// Verifies an assertion over `client_data` with a registered key. On success, store the
    /// returned counter as the key's `counter`.
    pub fn verify_assertion(
        &self,
        key: &RegisteredKey,
        assertion: &Assertion,
        client_data: &[u8],
    ) -> Result<AssertionResult> {
        verify_assertion(key, assertion, client_data)
    }
}

/// [`Verifier::verify_assertion`], which needs nothing but the registered key.
pub fn verify_assertion(
    key: &RegisteredKey,
    assertion: &Assertion,
    client_data: &[u8],
) -> Result<AssertionResult> {
    if assertion.v != WIRE_VERSION {
        return Err(Error::new(
            ErrorCode::Unsupported,
            format!("wire version {} isn't supported", assertion.v),
        ));
    }
    if b64decode(&assertion.key_id)? != b64decode(&key.key_id)? {
        return Err(Error::new(
            ErrorCode::WrongKey,
            "the assertion is by a different key",
        ));
    }
    let public_key = b64decode(&key.public_key)?;
    let blob = b64decode(&assertion.assertion)?;
    match key.platform {
        Platform::Ios => apple::verify_assertion(key, &public_key, &blob, client_data),
        Platform::Android => android::verify_assertion(key, &public_key, &blob, client_data),
    }
}

fn custom_roots(list: Option<&[String]>, what: &str) -> Result<Option<Vec<Root>>> {
    let Some(list) = list else {
        return Ok(None);
    };
    list.iter()
        .enumerate()
        .map(|(i, text)| {
            let der = x509::pem_or_der(text).ok_or_else(|| {
                Error::new(
                    ErrorCode::InvalidConfig,
                    format!("roots.{what}[{i}] isn't PEM or base64 DER"),
                )
            })?;
            Cert::parse(&der).map_err(|e| {
                Error::new(
                    ErrorCode::InvalidConfig,
                    format!("roots.{what}[{i}]: {}", e.message),
                )
            })?;
            Ok(Root {
                name: format!("custom-{what}-{i}"),
                der,
            })
        })
        .collect::<Result<Vec<_>>>()
        .map(Some)
}

fn prepare_android(config: AndroidConfig) -> Result<Prepared> {
    if config.package_name.is_empty() {
        return Err(Error::new(
            ErrorCode::InvalidConfig,
            "android needs packageName",
        ));
    }
    if config.signing_cert_digests.is_empty() {
        return Err(Error::new(
            ErrorCode::InvalidConfig,
            "android needs at least one signingCertDigests entry",
        ));
    }
    let digests = config
        .signing_cert_digests
        .iter()
        .map(|d| parse_digest(d))
        .collect::<Result<Vec<_>>>()?;
    let mut boot_keys = HashMap::new();
    let builtin = if config.known_os_boot_keys {
        roots::known_os_boot_keys()
    } else {
        Vec::new()
    };
    for key in builtin.iter().chain(config.boot_keys.iter()) {
        let hex = normalise_hex(&key.key);
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::new(
                ErrorCode::InvalidConfig,
                format!("boot key for {} isn't hex", key.name),
            ));
        }
        boot_keys.insert(hex, key.name.clone());
    }
    let revocations = config.revocations.clone();
    Ok(Prepared {
        config,
        digests,
        boot_keys,
        revocations,
    })
}

/// A SHA-256 digest given as hex (any case, colons allowed) or base64.
fn parse_digest(text: &str) -> Result<Vec<u8>> {
    let hex = normalise_hex(text);
    if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok((0..32)
            .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).expect("hex digits"))
            .collect());
    }
    match b64decode(text) {
        Ok(bytes) if bytes.len() == 32 => Ok(bytes),
        _ => Err(Error::new(
            ErrorCode::InvalidConfig,
            format!("signing certificate digest {text:?} isn't a SHA-256 digest in hex or base64"),
        )),
    }
}
