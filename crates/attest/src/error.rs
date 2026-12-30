//! Why verification failed: a stable [`ErrorCode`] for programs and a message for people.

use serde::Serialize;

/// Why an attestation or assertion was refused. The codes are part of the wire contract
/// (docs/attest/protocol.md): servers log and branch on them, so they never change meaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// The input doesn't parse: bad base64url, JSON, CBOR, DER or certificate structure.
    Malformed,
    /// A wire version, platform or format this verifier doesn't know.
    Unsupported,
    /// The verifier has no configuration for this platform (no `ios` or `android` section).
    PlatformNotConfigured,
    /// The configuration itself is invalid (a bad root certificate or signing digest).
    InvalidConfig,
    /// The certificate chain doesn't verify, or doesn't end at a trusted root.
    UntrustedChain,
    /// A certificate in the chain isn't valid at the given time.
    Expired,
    /// A certificate in the chain is on the revocation list.
    Revoked,
    /// The attestation is over a different challenge.
    ChallengeMismatch,
    /// The key ID doesn't match the attested key.
    KeyIdMismatch,
    /// The attestation is for another app (App ID or package name).
    WrongApp,
    /// The app is signed with a certificate that isn't in the allowed list (Android).
    WrongSigner,
    /// The key is kept in software, not in a TEE, StrongBox or the Secure Enclave.
    SoftwareKey,
    /// The key wasn't generated in hardware as a P-256 signing key (imported, or another type).
    KeyNotGenerated,
    /// An App Attest key from the development environment, and the policy doesn't allow it.
    DevelopmentEnvironment,
    /// The boot state or lock state doesn't meet the policy (Android).
    BootState,
    /// The OS security patch level is older than the policy's minimum (Android).
    PatchLevel,
    /// An assertion's signature doesn't verify against the registered key.
    BadSignature,
    /// An assertion's counter isn't greater than the last one accepted: a replay.
    CounterReplay,
    /// An assertion names a different key from the registered one.
    WrongKey,
}

impl ErrorCode {
    /// The code as it appears on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::Unsupported => "unsupported",
            Self::PlatformNotConfigured => "platform_not_configured",
            Self::InvalidConfig => "invalid_config",
            Self::UntrustedChain => "untrusted_chain",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
            Self::ChallengeMismatch => "challenge_mismatch",
            Self::KeyIdMismatch => "key_id_mismatch",
            Self::WrongApp => "wrong_app",
            Self::WrongSigner => "wrong_signer",
            Self::SoftwareKey => "software_key",
            Self::KeyNotGenerated => "key_not_generated",
            Self::DevelopmentEnvironment => "development_environment",
            Self::BootState => "boot_state",
            Self::PatchLevel => "patch_level",
            Self::BadSignature => "bad_signature",
            Self::CounterReplay => "counter_replay",
            Self::WrongKey => "wrong_key",
        }
    }
}

impl std::fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A refused attestation or assertion, or a bad configuration.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{code}: {message}")]
pub struct Error {
    /// What kind of failure, for programs.
    pub code: ErrorCode,
    /// What exactly, for people and logs.
    pub message: String,
}

impl Error {
    pub(crate) fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub(crate) fn malformed(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Malformed, message)
    }
}

/// This crate's `Result`.
pub type Result<T> = std::result::Result<T, Error>;
