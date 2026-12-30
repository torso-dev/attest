//! Attestations captured from real devices, verified against the pinned roots. Sources and
//! licences are in fixtures/README.md.

mod common;

use std::path::PathBuf;

use serde_json::{Value, json};
use torso_attest::{
    Assertion, Attestation, BootState, Environment, ErrorCode, Platform, Policy, SecurityLevel,
    Verifier, b64decode, b64encode, verify_assertion,
};

fn fixture(path: &str) -> String {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(path);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

// ---------- App Attest ----------

fn apple(name: &str) -> Value {
    serde_json::from_str(&fixture(&format!("apple/{name}.json"))).unwrap()
}

fn apple_verifier(f: &Value, allow_development: bool) -> Verifier {
    Verifier::from_json(
        &json!({ "ios": {
            "teamId": f["teamId"], "bundleId": f["bundleId"], "allowDevelopment": allow_development
        } })
        .to_string(),
    )
    .unwrap()
}

fn apple_attestation(f: &Value) -> Attestation {
    Attestation {
        v: 1,
        platform: Platform::Ios,
        key_id: f["keyId"].as_str().unwrap().into(),
        attestation: f["attestation"].as_str().unwrap().into(),
    }
}

#[test]
fn ios_14_3_development_device() {
    let f = apple("ios14_3_development");
    let challenge = b64decode(f["challenge"].as_str().unwrap()).unwrap();
    let at = f["attestedAt"].as_i64().unwrap();
    let att = apple_attestation(&f);

    // A development key, so only with allowDevelopment.
    let err = apple_verifier(&f, false)
        .verify_attestation(&att, &challenge, at)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::DevelopmentEnvironment);
    let mut key = apple_verifier(&f, true)
        .verify_attestation(&att, &challenge, at)
        .unwrap();
    assert_eq!(key.verdict.environment, Some(Environment::Development));
    assert_eq!(key.verdict.root, "apple-app-attestation-root-ca");
    assert!(key.receipt.is_some());

    // The wrong challenge, another app, years later.
    let v = apple_verifier(&f, true);
    assert_eq!(
        v.verify_attestation(&att, b"other", at).unwrap_err().code,
        ErrorCode::ChallengeMismatch
    );
    assert_eq!(
        v.verify_attestation(&att, &challenge, 1_800_000_000)
            .unwrap_err()
            .code,
        ErrorCode::Expired
    );
    let other = Verifier::from_json(
        &json!({ "ios": { "teamId": f["teamId"], "bundleId": "com.example.other", "allowDevelopment": true } })
            .to_string(),
    )
    .unwrap();
    assert_eq!(
        other
            .verify_attestation(&att, &challenge, at)
            .unwrap_err()
            .code,
        ErrorCode::WrongApp
    );

    // The assertion that device made next, with counter 1.
    let a = &f["assertion"];
    let assertion = Assertion {
        v: 1,
        key_id: key.key_id.clone(),
        assertion: a["assertion"].as_str().unwrap().into(),
    };
    let client_data = b64decode(a["clientData"].as_str().unwrap()).unwrap();
    let r = verify_assertion(&key, &assertion, &client_data).unwrap();
    assert_eq!(r.counter, a["counter"].as_u64().unwrap());
    key.counter = r.counter;
    assert_eq!(
        verify_assertion(&key, &assertion, &client_data)
            .unwrap_err()
            .code,
        ErrorCode::CounterReplay
    );
    key.counter = 0;
    assert_eq!(
        verify_assertion(&key, &assertion, b"tampered")
            .unwrap_err()
            .code,
        ErrorCode::BadSignature
    );
}

#[test]
fn chiff_device() {
    let f = apple("chiff_production");
    let challenge = b64decode(f["challenge"].as_str().unwrap()).unwrap();
    let at = f["attestedAt"].as_i64().unwrap();
    let key = apple_verifier(&f, true)
        .verify_attestation(&apple_attestation(&f), &challenge, at)
        .unwrap();
    let public = hex_decode(f["publicKeyHex"].as_str().unwrap());
    assert_eq!(key.public_key, b64encode(&public));

    let a = &f["assertion"];
    let assertion = Assertion {
        v: 1,
        key_id: key.key_id.clone(),
        assertion: a["assertion"].as_str().unwrap().into(),
    };
    let client_data = b64decode(a["clientData"].as_str().unwrap()).unwrap();
    verify_assertion(&key, &assertion, &client_data).unwrap();
}

fn hex_decode(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
        .collect()
}

// ---------- Android ----------

struct AndroidFixture {
    chain: Vec<u8>,
    key_id: Vec<u8>,
    challenge: Vec<u8>,
    package: String,
    digests: Vec<String>,
    created: i64,
}

/// The fixture's chain as concatenated DER, with the facts its JSON records.
fn android(name: &str) -> AndroidFixture {
    let pem = fixture(&format!("android/{name}.pem"));
    let mut chain = Vec::new();
    for block in pem.split("-----BEGIN CERTIFICATE-----").skip(1) {
        let body = block.split("-----END CERTIFICATE-----").next().unwrap();
        let b64: String = body.chars().filter(|c| !c.is_whitespace()).collect();
        chain.push(b64decode(&b64).unwrap());
    }
    // Some of the metadata files start with `//` comment lines.
    let text: String = fixture(&format!("android/{name}.json"))
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    let meta: Value = serde_json::from_str(&text).unwrap();
    // The leaf's P-256 point follows the curve OID in its SubjectPublicKeyInfo.
    let marker = [
        0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    let leaf = &chain[0];
    let key_id = leaf
        .windows(marker.len())
        .position(|w| w == marker)
        .map_or_else(
            || vec![0; 32],
            |at| common::sha256(&leaf[at + marker.len()..at + marker.len() + 65]),
        );
    let app = &meta["softwareEnforced"]["attestationApplicationId"];
    AndroidFixture {
        chain: chain.concat(),
        key_id,
        challenge: b64decode(meta["attestationChallenge"].as_str().unwrap()).unwrap(),
        package: app["packages"][0]["name"].as_str().unwrap().into(),
        digests: app["signatures"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().to_owned())
            .collect(),
        created: meta["softwareEnforced"]["creationDateTime"]
            .as_str()
            .unwrap()
            .parse::<i64>()
            .unwrap()
            / 1000,
    }
}

impl AndroidFixture {
    fn verifier(&self, extra: Value) -> Verifier {
        let mut android =
            json!({ "packageName": self.package, "signingCertDigests": self.digests });
        if let Value::Object(m) = extra {
            for (k, v) in m {
                android[k] = v;
            }
        }
        Verifier::from_json(&json!({ "android": android }).to_string()).unwrap()
    }

    fn attestation(&self) -> Attestation {
        Attestation {
            v: 1,
            platform: Platform::Android,
            key_id: b64encode(&self.key_id),
            attestation: b64encode(&self.chain),
        }
    }

    fn verify(&self, extra: Value, now: i64) -> torso_attest::Result<torso_attest::RegisteredKey> {
        self.verifier(extra)
            .verify_attestation(&self.attestation(), &self.challenge, now)
    }
}

#[test]
fn pixel_9_pro_tee_remotely_provisioned_rsa_root() {
    let f = android("caiman_sdk36_TEE_EC_RKP");
    let key = f.verify(json!({ "policy": "stock" }), f.created).unwrap();
    let v = &key.verdict;
    assert_eq!(v.security_level, SecurityLevel::Tee);
    assert_eq!(v.root, "google-hardware-attestation-root-rsa");
    assert_eq!(v.level, Some(Policy::Stock));
    assert_eq!(v.boot_state, Some(BootState::Verified));
    assert_eq!(v.device_locked, Some(true));
    assert_eq!(v.os_version, Some(160_000));
    assert_eq!(v.os_patch_level, Some(202_511));
    assert_eq!(v.vendor_patch_level, Some(20_251_105));
    assert_eq!(v.attestation_version, Some(400));

    // Remotely provisioned certificates live for days: long after, the chain has expired.
    assert_eq!(
        f.verify(json!({}), f.created + 90 * 86_400)
            .unwrap_err()
            .code,
        ErrorCode::Expired
    );
    // Every rejection a real chain can hit without re-signing.
    assert_eq!(
        f.verifier(json!({}))
            .verify_attestation(&f.attestation(), b"other", f.created)
            .unwrap_err()
            .code,
        ErrorCode::ChallengeMismatch
    );
    let wrong_package = Verifier::from_json(
        &json!({ "android": { "packageName": "com.example", "signingCertDigests": f.digests } })
            .to_string(),
    )
    .unwrap();
    assert_eq!(
        wrong_package
            .verify_attestation(&f.attestation(), &f.challenge, f.created)
            .unwrap_err()
            .code,
        ErrorCode::WrongApp
    );
    let wrong_signer = Verifier::from_json(
        &json!({ "android": { "packageName": f.package, "signingCertDigests": ["00".repeat(32)] } })
            .to_string(),
    )
    .unwrap();
    assert_eq!(
        wrong_signer
            .verify_attestation(&f.attestation(), &f.challenge, f.created)
            .unwrap_err()
            .code,
        ErrorCode::WrongSigner
    );
    assert_eq!(
        f.verify(json!({ "minOsPatchLevel": 202_512 }), f.created)
            .unwrap_err()
            .code,
        ErrorCode::PatchLevel
    );
}

#[test]
fn pixel_9_pro_strongbox() {
    let f = android("caiman_sdk36_SB_EC_RKP");
    let key = f.verify(json!({}), f.created).unwrap();
    assert_eq!(key.verdict.security_level, SecurityLevel::Strongbox);
}

#[test]
fn pixel_with_the_2025_ecdsa_root() {
    for name in [
        "tegu_sdk36_TEE_EC_2026_ROOT",
        "tegu_sdk36_SB_EC_2026_ROOT",
        "frankel_sdk37_TEE_EC_2026",
    ] {
        let f = android(name);
        let key = f
            .verify(json!({}), f.created)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(key.verdict.root, "google-key-attestation-ca1", "{name}");
    }
}

#[test]
fn factory_provisioned_devices() {
    // The Pixel 2 (walleye) reports a creation time in August 2026, after its chain expired, so
    // it's checked at the start of 2026 instead.
    for (name, at) in [
        ("blueline_sdk28_TEE_EC_NONE", None),
        ("akita_sdk34_TEE_EC_NONE", None),
        ("walleye_sdk27_TEE_EC_NONE", Some(1_767_225_600)),
    ] {
        let f = android(name);
        let key = f
            .verify(json!({}), at.unwrap_or(f.created))
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(
            key.verdict.root, "google-hardware-attestation-root-rsa",
            "{name}"
        );
    }
    // The Pixel 2's batch certificate expired in May 2026: it no longer verifies.
    let f = android("walleye_sdk27_TEE_EC_NONE");
    assert_eq!(
        f.verify(json!({}), 1_796_601_600).unwrap_err().code,
        ErrorCode::Expired
    );
    f.verify(json!({ "allowExpiredChain": true }), 1_796_601_600)
        .unwrap();

    // An Xperia 10 III attested on 2026-06-04, after its batch certificates expired on
    // 2026-05-24: refused by default, accepted when expired chains are allowed.
    let f = android("sony-xperia10-iii_sdk33_TEE_EC");
    assert_eq!(
        f.verify(json!({}), f.created).unwrap_err().code,
        ErrorCode::Expired
    );
    let key = f
        .verify(json!({ "allowExpiredChain": true }), f.created)
        .unwrap();
    assert_eq!(key.verdict.root, "google-hardware-attestation-root-rsa");
}

#[test]
fn revoked_intermediate() {
    let f = android("caiman_sdk36_TEE_EC_RKP");
    // The "Droid CA3" intermediate of this chain.
    let list =
        json!({ "entries": { "ed74866372b0791cf1478b39fad0f755593ad3": { "status": "REVOKED" } } });
    assert_eq!(
        f.verify(json!({ "revocations": list }), f.created)
            .unwrap_err()
            .code,
        ErrorCode::Revoked
    );
    // Google's sample list doesn't name it.
    let sample: Value =
        serde_json::from_str(&fixture("android/google-status-sample.json")).unwrap();
    f.verify(json!({ "revocations": sample }), f.created)
        .unwrap();
}

#[test]
fn rsa_keys_are_refused() {
    let f = android("blueline_sdk28_TEE_RSA_NONE");
    assert_eq!(
        f.verify(json!({}), f.created).unwrap_err().code,
        ErrorCode::KeyNotGenerated
    );
}

#[test]
fn software_attestation_is_refused() {
    // Android's software attestation root (a userdebug Pixel XL): not a trusted root at all,
    // and a software attestation even when its root is trusted.
    let f = android("marlin_sdk29_TEE_EC_NONE");
    assert_eq!(
        f.verify(json!({}), f.created).unwrap_err().code,
        ErrorCode::UntrustedChain
    );
    let pem = fixture("android/marlin_sdk29_TEE_EC_NONE.pem");
    let root = pem.split("-----BEGIN CERTIFICATE-----").last().unwrap();
    let v = Verifier::from_json(
        &json!({
            "android": { "packageName": f.package, "signingCertDigests": f.digests },
            "roots": { "android": [format!("-----BEGIN CERTIFICATE-----{root}")] },
        })
        .to_string(),
    )
    .unwrap();
    assert_eq!(
        v.verify_attestation(&f.attestation(), &f.challenge, f.created)
            .unwrap_err()
            .code,
        ErrorCode::SoftwareKey
    );
}
