//! Android Key Attestation: the certificate chain `KeyStore.getCertificateChain` returns for a key
//! generated with `setAttestationChallenge`, and the per-request signatures made with that key.
//!
//! The leaf certificate's key description extension (1.3.6.1.4.1.11129.2.1.17) is written by the
//! TEE or StrongBox, so once the chain verifies to Google's root its `hardwareEnforced` list is
//! what the secure hardware says: the key's properties, the boot state, the patch levels. The
//! challenge is signed by the hardware too.
//!
//! The app (`attestationApplicationId`: package name and signing certificates) is different: the
//! hardware signs it, but Android's keystore service supplies it, so it is only as trustworthy as
//! the OS. Pair it with a boot policy that requires a verified, locked boot when that matters.

use std::collections::HashMap;

use p256::ecdsa::signature::Verifier as _;
use sha2::{Digest as _, Sha256};

use crate::der::{self, Class, Tlv};
use crate::error::{Error, ErrorCode, Result};
use crate::revocation::RevocationList;
use crate::verifier::AndroidConfig;
use crate::wire::{
    AssertionResult, BootState, Platform, Policy, RegisteredKey, SecurityLevel, Verdict,
    WIRE_VERSION, b64encode,
};
use crate::x509::{self, Cert, KeyAlg, Root, oid};

/// The domain-separation prefix of the message an Android assertion signs (32 ASCII bytes).
pub const ANDROID_ASSERTION_DOMAIN: &[u8; 32] = b"torso-attest/android-assertion/1";

/// The most certificates accepted in a chain.
const MAX_CHAIN: usize = 10;

// AuthorizationList tags (Keymaster/KeyMint `Tag` numbers without their type bits).
const TAG_ALGORITHM: u32 = 2;
const TAG_EC_CURVE: u32 = 10;
const TAG_ORIGIN: u32 = 702;
const TAG_ROOT_OF_TRUST: u32 = 704;
const TAG_OS_VERSION: u32 = 705;
const TAG_OS_PATCH_LEVEL: u32 = 706;
const TAG_ATTESTATION_APPLICATION_ID: u32 = 709;
const TAG_VENDOR_PATCH_LEVEL: u32 = 718;
const TAG_BOOT_PATCH_LEVEL: u32 = 719;

const ALGORITHM_EC: u64 = 3;
const EC_CURVE_P256: u64 = 1;
const ORIGIN_GENERATED: u64 = 0;

/// The configuration, with digests and boot keys decoded once.
#[derive(Debug, Clone)]
pub(crate) struct Prepared {
    pub config: AndroidConfig,
    pub digests: Vec<Vec<u8>>,
    /// Lowercase hex boot key digest → OS name.
    pub boot_keys: HashMap<String, String>,
    pub revocations: Option<RevocationList>,
}

/// `SecurityLevel ::= ENUMERATED { Software (0), TrustedEnvironment (1), StrongBox (2) }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Level {
    Software,
    Tee,
    StrongBox,
}

fn level(tlv: Tlv<'_>, what: &str) -> Result<Level> {
    match tlv.uint(what)? {
        0 => Ok(Level::Software),
        1 => Ok(Level::Tee),
        2 => Ok(Level::StrongBox),
        _ => Err(Error::malformed(format!("{what}: unknown security level"))),
    }
}

/// An `AuthorizationList`: its explicitly tagged fields, by tag. The first of a repeated tag wins.
fn authorization_list<'a>(tlv: Tlv<'a>, what: &str) -> Result<HashMap<u32, Tlv<'a>>> {
    let mut fields = HashMap::new();
    let mut r = tlv.expect(der::SEQUENCE, what)?.reader();
    while !r.is_empty() {
        let tagged = r.read(what)?;
        if tagged.class != Class::Context || !tagged.constructed {
            return Err(Error::malformed(format!("{what}: untagged field")));
        }
        let inner = der::parse_one(tagged.value, what)?;
        fields.entry(tagged.tag).or_insert(inner);
    }
    Ok(fields)
}

struct RootOfTrust<'a> {
    verified_boot_key: &'a [u8],
    device_locked: bool,
    state: BootState,
}

fn root_of_trust(tlv: Tlv<'_>) -> Result<RootOfTrust<'_>> {
    let mut r = tlv.expect(der::SEQUENCE, "rootOfTrust")?.reader();
    let verified_boot_key = r.read("verifiedBootKey")?.octets("verifiedBootKey")?;
    let device_locked = r.read("deviceLocked")?.boolean("deviceLocked")?;
    let state = match r.read("verifiedBootState")?.uint("verifiedBootState")? {
        0 => BootState::Verified,
        1 => BootState::SelfSigned,
        2 => BootState::Unverified,
        3 => BootState::Failed,
        _ => return Err(Error::malformed("verifiedBootState: unknown value")),
    };
    Ok(RootOfTrust {
        verified_boot_key,
        device_locked,
        state,
    })
}

/// `AttestationApplicationId ::= SEQUENCE { packageInfos SET OF SEQUENCE { packageName OCTET
/// STRING, version INTEGER }, signatureDigests SET OF OCTET STRING }`.
fn application_id(bytes: &[u8]) -> Result<(Vec<String>, Vec<&[u8]>)> {
    let what = "attestationApplicationId";
    let seq = der::parse_one(bytes, what)?.expect(der::SEQUENCE, what)?;
    let mut r = seq.reader();
    let infos = r.read(what)?.expect(der::SET, what)?;
    let digests = r.read(what)?.expect(der::SET, what)?;
    let mut packages = Vec::new();
    let mut i = infos.reader();
    while !i.is_empty() {
        let info = i.read(what)?.expect(der::SEQUENCE, what)?;
        let name = info.reader().read(what)?.octets("packageName")?;
        packages.push(String::from_utf8_lossy(name).into_owned());
    }
    let mut out = Vec::new();
    let mut d = digests.reader();
    while !d.is_empty() {
        out.push(d.read(what)?.octets("signatureDigest")?);
    }
    Ok((packages, out))
}

// One check after another, in the order docs/attest/platforms.md lists them.
#[expect(
    clippy::too_many_lines,
    reason = "a flat list of checks reads best in order"
)]
pub(crate) fn verify_attestation(
    prepared: &Prepared,
    roots: &[Root],
    key_id: &[u8],
    attestation: &[u8],
    challenge: &[u8],
    now: i64,
) -> Result<RegisteredKey> {
    let config = &prepared.config;
    let raw_chain = x509::split_concatenated(attestation)?;
    if raw_chain.is_empty() || raw_chain.len() > MAX_CHAIN {
        return Err(Error::malformed(
            "the certificate chain is empty or too long",
        ));
    }
    let chain = raw_chain
        .iter()
        .map(|c| Cert::parse(c))
        .collect::<Result<Vec<_>>>()?;

    // The chain, to a pinned root. The leaf's own validity isn't checked: devices write
    // placeholder dates (1970 to 2048 or 2106) into it.
    let root = x509::verify_chain(&chain, roots, now, false, !config.allow_expired_chain)?;

    if let Some(list) = &prepared.revocations {
        for cert in &chain {
            let serial = cert.serial_hex();
            if list.contains(&serial) {
                return Err(Error::new(
                    ErrorCode::Revoked,
                    format!("certificate {serial} in the chain is revoked"),
                ));
            }
        }
    }

    // Only the leaf may carry a key description. Any key in the TEE can sign arbitrary data, so
    // a chain whose second certificate is itself an attested key could end in a forged leaf.
    let leaf = &chain[0];
    if chain[1..]
        .iter()
        .any(|c| c.extension(oid::ANDROID_KEY_DESCRIPTION).is_some())
    {
        return Err(Error::new(
            ErrorCode::UntrustedChain,
            "a certificate other than the leaf carries a key description",
        ));
    }
    let description = leaf
        .extension(oid::ANDROID_KEY_DESCRIPTION)
        .ok_or_else(|| Error::malformed("the leaf certificate has no key description extension"))?;

    // KeyDescription ::= SEQUENCE { attestationVersion, attestationSecurityLevel,
    //   keyMintVersion, keyMintSecurityLevel, attestationChallenge, uniqueId,
    //   softwareEnforced, hardwareEnforced, ... }
    let desc =
        der::parse_one(description, "key description")?.expect(der::SEQUENCE, "key description")?;
    let mut r = desc.reader();
    let attestation_version = r.read("attestationVersion")?.uint("attestationVersion")?;
    let attestation_level = level(
        r.read("attestationSecurityLevel")?,
        "attestationSecurityLevel",
    )?;
    let key_mint_version = r.read("keyMintVersion")?.uint("keyMintVersion")?;
    let key_mint_level = level(r.read("keyMintSecurityLevel")?, "keyMintSecurityLevel")?;
    let attested_challenge = r
        .read("attestationChallenge")?
        .octets("attestationChallenge")?;
    r.read("uniqueId")?;
    let software = authorization_list(r.read("softwareEnforced")?, "softwareEnforced")?;
    let hardware = authorization_list(r.read("hardwareEnforced")?, "hardwareEnforced")?;

    // Hardware, not software.
    if attestation_level == Level::Software || key_mint_level == Level::Software {
        return Err(Error::new(
            ErrorCode::SoftwareKey,
            "the key or its attestation is in software, not in a TEE or StrongBox",
        ));
    }

    // The challenge.
    if attested_challenge != challenge {
        return Err(Error::new(
            ErrorCode::ChallengeMismatch,
            "the attestation is over a different challenge",
        ));
    }

    // The app: package name and signing certificates.
    let app_id = software
        .get(&TAG_ATTESTATION_APPLICATION_ID)
        .or_else(|| hardware.get(&TAG_ATTESTATION_APPLICATION_ID))
        .ok_or_else(|| Error::malformed("no attestationApplicationId"))?
        .octets("attestationApplicationId")?;
    let (packages, digests) = application_id(app_id)?;
    if !packages.contains(&config.package_name) {
        return Err(Error::new(
            ErrorCode::WrongApp,
            format!(
                "the attestation is for {}, not {}",
                packages.join(", "),
                config.package_name
            ),
        ));
    }
    if digests.is_empty()
        || !digests
            .iter()
            .all(|d| prepared.digests.iter().any(|a| a == d))
    {
        return Err(Error::new(
            ErrorCode::WrongSigner,
            "the app is signed with a certificate that isn't in signingCertDigests",
        ));
    }

    // A P-256 key generated inside the secure hardware, not imported. Each property must be
    // hardware-enforced: a key description that leaves one out proves nothing about it.
    let hardware_uint = |tag: u32, name: &'static str| -> Result<u64> {
        hardware
            .get(&tag)
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::KeyNotGenerated,
                    format!("the hardware doesn't attest the key's {name}"),
                )
            })?
            .uint(name)
    };
    if hardware_uint(TAG_ORIGIN, "origin")? != ORIGIN_GENERATED {
        return Err(Error::new(
            ErrorCode::KeyNotGenerated,
            "the key was imported, not generated in hardware",
        ));
    }
    if hardware_uint(TAG_ALGORITHM, "algorithm")? != ALGORITHM_EC {
        return Err(Error::new(
            ErrorCode::KeyNotGenerated,
            "the key isn't an EC key",
        ));
    }
    if hardware_uint(TAG_EC_CURVE, "ecCurve")? != EC_CURVE_P256 {
        return Err(Error::new(
            ErrorCode::KeyNotGenerated,
            "the key isn't on P-256",
        ));
    }
    if leaf.key.alg != KeyAlg::P256 || leaf.key.bits.len() != 65 {
        return Err(Error::new(
            ErrorCode::KeyNotGenerated,
            "the attested key isn't an uncompressed P-256 point",
        ));
    }
    if Sha256::digest(leaf.key.bits).as_slice() != key_id {
        return Err(Error::new(
            ErrorCode::KeyIdMismatch,
            "key ID isn't the attested public key's hash",
        ));
    }

    // The boot chain, against the policy.
    let trust = root_of_trust(
        *hardware
            .get(&TAG_ROOT_OF_TRUST)
            .ok_or_else(|| Error::malformed("no hardware-enforced rootOfTrust"))?,
    )?;
    let boot_key_hex = der::hex(trust.verified_boot_key);
    let known_os = prepared.boot_keys.get(&boot_key_hex).cloned();
    let reached = if trust.device_locked && trust.state == BootState::Verified {
        Policy::Stock
    } else if trust.device_locked && trust.state == BootState::SelfSigned && known_os.is_some() {
        Policy::Locked
    } else {
        Policy::Hardware
    };
    if reached < config.policy {
        return Err(Error::new(
            ErrorCode::BootState,
            format!(
                "boot state {:?} with the bootloader {} doesn't meet the {:?} policy",
                trust.state,
                if trust.device_locked {
                    "locked"
                } else {
                    "unlocked"
                },
                config.policy
            ),
        ));
    }

    let number = |tag: u32, what: &str| -> Result<Option<u64>> {
        hardware.get(&tag).map(|t| t.uint(what)).transpose()
    };
    let os_patch_level = number(TAG_OS_PATCH_LEVEL, "osPatchLevel")?;
    if let Some(min) = config.min_os_patch_level
        && os_patch_level.is_none_or(|p| p < min)
    {
        return Err(Error::new(
            ErrorCode::PatchLevel,
            format!(
                "OS patch level {} is older than {min}",
                os_patch_level.map_or_else(|| "(none)".to_owned(), |p| p.to_string())
            ),
        ));
    }

    Ok(RegisteredKey {
        v: WIRE_VERSION,
        key_id: b64encode(key_id),
        platform: Platform::Android,
        public_key: b64encode(leaf.key.bits),
        counter: 0,
        app_id: config.package_name.clone(),
        verdict: Verdict {
            security_level: if attestation_level == Level::StrongBox {
                SecurityLevel::Strongbox
            } else {
                SecurityLevel::Tee
            },
            root,
            environment: None,
            level: Some(reached),
            boot_state: Some(trust.state),
            device_locked: Some(trust.device_locked),
            verified_boot_key: Some(boot_key_hex),
            known_os,
            os_version: number(TAG_OS_VERSION, "osVersion")?,
            os_patch_level,
            vendor_patch_level: number(TAG_VENDOR_PATCH_LEVEL, "vendorPatchLevel")?,
            boot_patch_level: number(TAG_BOOT_PATCH_LEVEL, "bootPatchLevel")?,
            attestation_version: Some(attestation_version),
            key_mint_version: Some(key_mint_version),
        },
        receipt: None,
    })
}

/// The message an Android assertion signs: [`ANDROID_ASSERTION_DOMAIN`], the counter as 8 bytes
/// big-endian, then SHA-256 of the client data. The device signs it with `SHA256withECDSA`.
pub fn android_assertion_message(counter: u64, client_data: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(72);
    message.extend_from_slice(ANDROID_ASSERTION_DOMAIN);
    message.extend_from_slice(&counter.to_be_bytes());
    message.extend_from_slice(&Sha256::digest(client_data));
    message
}

pub(crate) fn verify_assertion(
    key: &RegisteredKey,
    public_key: &[u8],
    assertion: &[u8],
    client_data: &[u8],
) -> Result<AssertionResult> {
    if assertion.len() < 8 + 8 {
        return Err(Error::malformed("assertion is too short"));
    }
    let (counter_bytes, signature) = assertion.split_at(8);
    let counter = u64::from_be_bytes(counter_bytes.try_into().expect("8 bytes"));
    let verifying = p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key)
        .map_err(|_| Error::malformed("registered public key isn't a P-256 point"))?;
    let sig = x509::ecdsa_raw(signature, 32)
        .and_then(|raw| p256::ecdsa::Signature::from_slice(&raw).ok())
        .ok_or_else(|| Error::new(ErrorCode::BadSignature, "assertion signature is malformed"))?;
    if verifying
        .verify(&android_assertion_message(counter, client_data), &sig)
        .is_err()
    {
        return Err(Error::new(
            ErrorCode::BadSignature,
            "assertion signature doesn't verify",
        ));
    }
    if counter <= key.counter {
        return Err(Error::new(
            ErrorCode::CounterReplay,
            format!("counter {counter} isn't greater than {}", key.counter),
        ));
    }
    Ok(AssertionResult { counter })
}
