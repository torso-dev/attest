//! Android Key Attestation against synthetic chains: every rejection path.

mod common;

use common::{AndroidDevice, KeyDescription, NOW, PACKAGE, intermediate, root};
use serde_json::json;
use torso_attest::{
    BootState, ErrorCode, Policy, SecurityLevel, Verifier, b64encode, verify_assertion,
};

const CHALLENGE: &[u8] = b"server challenge";

fn verifier(device: &AndroidDevice, extra: serde_json::Value) -> Verifier {
    Verifier::from_json(&device.config(extra)).unwrap()
}

fn code(device: &AndroidDevice, desc: &KeyDescription, extra: serde_json::Value) -> ErrorCode {
    verifier(device, extra)
        .verify_attestation(&device.attest(desc), CHALLENGE, NOW)
        .unwrap_err()
        .code
}

#[test]
fn accepts_a_tee_key() {
    let d = AndroidDevice::new();
    let key = verifier(&d, json!({}))
        .verify_attestation(&d.attest(&KeyDescription::default()), CHALLENGE, NOW)
        .unwrap();
    assert_eq!(key.app_id, PACKAGE);
    assert_eq!(key.key_id, b64encode(&d.key_id));
    assert_eq!(key.public_key, b64encode(d.key.public_key_raw()));
    assert_eq!(key.counter, 0);
    let v = &key.verdict;
    assert_eq!(v.security_level, SecurityLevel::Tee);
    assert_eq!(v.level, Some(Policy::Stock));
    assert_eq!(v.boot_state, Some(BootState::Verified));
    assert_eq!(v.device_locked, Some(true));
    assert_eq!(v.verified_boot_key.as_deref(), Some(&*"ab".repeat(32)));
    assert_eq!(v.os_patch_level, Some(202_605));
    assert_eq!(v.vendor_patch_level, Some(20_260_505));
    assert_eq!(v.root, "custom-android-0");
}

#[test]
fn reports_strongbox() {
    let d = AndroidDevice::new();
    let desc = KeyDescription {
        attestation_level: 2,
        key_mint_level: 2,
        ..KeyDescription::default()
    };
    let key = verifier(&d, json!({}))
        .verify_attestation(&d.attest(&desc), CHALLENGE, NOW)
        .unwrap();
    assert_eq!(key.verdict.security_level, SecurityLevel::Strongbox);
}

#[test]
fn rejects_the_wrong_challenge() {
    let d = AndroidDevice::new();
    let desc = KeyDescription {
        challenge: b"another challenge".to_vec(),
        ..KeyDescription::default()
    };
    assert_eq!(code(&d, &desc, json!({})), ErrorCode::ChallengeMismatch);
}

#[test]
fn rejects_another_package() {
    let d = AndroidDevice::new();
    let desc = KeyDescription {
        packages: vec!["com.example.repackaged".into()],
        ..KeyDescription::default()
    };
    assert_eq!(code(&d, &desc, json!({})), ErrorCode::WrongApp);
}

#[test]
fn rejects_another_signer() {
    let d = AndroidDevice::new();
    let desc = KeyDescription {
        digests: vec![vec![0x22; 32]],
        ..KeyDescription::default()
    };
    assert_eq!(code(&d, &desc, json!({})), ErrorCode::WrongSigner);
    // Every reported signer must be allowed, not just one of them.
    let desc = KeyDescription {
        digests: vec![common::SIGNER.to_vec(), vec![0x22; 32]],
        ..KeyDescription::default()
    };
    assert_eq!(code(&d, &desc, json!({})), ErrorCode::WrongSigner);
    let desc = KeyDescription {
        digests: vec![],
        ..KeyDescription::default()
    };
    assert_eq!(code(&d, &desc, json!({})), ErrorCode::WrongSigner);
}

#[test]
fn accepts_a_signer_digest_in_base64() {
    let d = AndroidDevice::new();
    let v = Verifier::from_json(
        &json!({
            "android": { "packageName": PACKAGE, "signingCertDigests": [b64encode(&common::SIGNER)] },
            "roots": { "android": [d.root.pem()] },
        })
        .to_string(),
    )
    .unwrap();
    v.verify_attestation(&d.attest(&KeyDescription::default()), CHALLENGE, NOW)
        .unwrap();
}

#[test]
fn rejects_software_keys() {
    let d = AndroidDevice::new();
    for (a, k) in [(0, 1), (1, 0), (0, 0)] {
        let desc = KeyDescription {
            attestation_level: a,
            key_mint_level: k,
            ..KeyDescription::default()
        };
        assert_eq!(code(&d, &desc, json!({})), ErrorCode::SoftwareKey);
    }
}

#[test]
fn rejects_imported_and_non_ec_keys() {
    let d = AndroidDevice::new();
    let imported = KeyDescription {
        origin: 2,
        ..KeyDescription::default()
    };
    assert_eq!(code(&d, &imported, json!({})), ErrorCode::KeyNotGenerated);
    let rsa = KeyDescription {
        algorithm: 1,
        ..KeyDescription::default()
    };
    assert_eq!(code(&d, &rsa, json!({})), ErrorCode::KeyNotGenerated);
    // A key description that doesn't say how the key was made proves nothing about it.
    for tag in [2, 10, 702] {
        let silent = KeyDescription {
            omit_hardware: vec![tag],
            ..KeyDescription::default()
        };
        assert_eq!(
            code(&d, &silent, json!({})),
            ErrorCode::KeyNotGenerated,
            "without tag {tag}"
        );
    }
}

#[test]
fn rejects_a_key_id_for_another_key() {
    let d = AndroidDevice::new();
    let mut att = d.attest(&KeyDescription::default());
    att.key_id = b64encode(&[7; 32]);
    let err = verifier(&d, json!({}))
        .verify_attestation(&att, CHALLENGE, NOW)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::KeyIdMismatch);
}

#[test]
fn rejects_an_untrusted_root() {
    let d = AndroidDevice::new();
    // The pinned Google roots, not this test root.
    let v = Verifier::from_json(
        &json!({ "android": { "packageName": PACKAGE, "signingCertDigests": [common::hex(&common::SIGNER)] } })
            .to_string(),
    )
    .unwrap();
    let err = v
        .verify_attestation(&d.attest(&KeyDescription::default()), CHALLENGE, NOW)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::UntrustedChain);

    // A chain from another root, presented with the trusted root's certificate appended.
    let other = root("Other root");
    let batch = intermediate("Other batch", &other, 5, (2020, 2035));
    let leaf = d.leaf(&d.key, &batch, &KeyDescription::default());
    let att = d.attest_chain(&[&leaf, &batch.der, &d.root.der]);
    let err = verifier(&d, json!({}))
        .verify_attestation(&att, CHALLENGE, NOW)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::UntrustedChain);
}

#[test]
fn rejects_a_tampered_certificate() {
    let d = AndroidDevice::new();
    let mut leaf = d.leaf(&d.key, &d.batch, &KeyDescription::default());
    // Flip a byte of the challenge inside the signed part.
    let at = leaf
        .windows(CHALLENGE.len())
        .position(|w| w == CHALLENGE)
        .unwrap();
    leaf[at] ^= 1;
    let att = d.attest_chain(&[&leaf, &d.batch.der, &d.root.der]);
    let err = verifier(&d, json!({}))
        .verify_attestation(&att, b"rerver challenge", NOW)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::UntrustedChain);
}

#[test]
fn rejects_a_chain_through_a_certificate_that_is_not_a_ca() {
    use rcgen::{IsCa, KeyUsagePurpose, PKCS_ECDSA_P384_SHA384};
    let d = AndroidDevice::new();
    let explicit_no_ca = |p: &mut rcgen::CertificateParams| p.is_ca = IsCa::ExplicitNoCa;
    let signing_only = |p: &mut rcgen::CertificateParams| {
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    };
    for (what, adjust) in [
        (
            "basicConstraints cA false",
            &explicit_no_ca as &dyn Fn(&mut _),
        ),
        ("keyUsage without keyCertSign", &signing_only),
    ] {
        let key = rcgen::KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let mut params = common::params("Not a CA", true, 0x78, (2020, 2035));
        adjust(&mut params);
        let der = params
            .signed_by(&key, &d.root.issuer())
            .unwrap()
            .der()
            .to_vec();
        let not_ca = common::Ca { key, params, der };
        let batch = intermediate("Test TEE batch", &not_ca, 0x79, (2020, 2035));
        let leaf = d.leaf(&d.key, &batch, &KeyDescription::default());
        let att = d.attest_chain(&[&leaf, &batch.der, &not_ca.der, &d.root.der]);
        let err = verifier(&d, json!({}))
            .verify_attestation(&att, CHALLENGE, NOW)
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::UntrustedChain, "{what}");
    }
}

#[test]
fn rejects_a_leaf_forged_under_an_attested_key() {
    // Any TEE key can sign arbitrary bytes, so it can sign a certificate. A chain whose
    // second certificate is an attested key (it carries a key description) is refused.
    let d = AndroidDevice::new();
    let genuine_key = common::p256();
    let genuine = common::Ca {
        der: d.leaf(&genuine_key, &d.batch, &KeyDescription::default()),
        params: {
            let mut p = common::params("Android Keystore Key", true, 1, (1970, 2106));
            p.custom_extensions.clear();
            p
        },
        key: genuine_key,
    };
    let forged = d.leaf(&d.key, &genuine, &KeyDescription::default());
    let att = d.attest_chain(&[&forged, &genuine.der, &d.batch.der, &d.root.der]);
    let err = verifier(&d, json!({}))
        .verify_attestation(&att, CHALLENGE, NOW)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::UntrustedChain);
    // Refused for the key description, not for a bad signature: the signatures all verify.
    assert!(err.message.contains("key description"), "{err}");
}

#[test]
fn rejects_an_expired_intermediate() {
    let d = AndroidDevice::new();
    let old = intermediate("Expired batch", &d.root, 9, (2020, 2025));
    let leaf = d.leaf(&d.key, &old, &KeyDescription::default());
    let att = d.attest_chain(&[&leaf, &old.der, &d.root.der]);
    let err = verifier(&d, json!({}))
        .verify_attestation(&att, CHALLENGE, NOW)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Expired);
}

#[test]
fn rejects_a_revoked_intermediate() {
    let d = AndroidDevice::new();
    let revocations =
        json!({ "entries": { "77": { "status": "REVOKED", "reason": "KEY_COMPROMISE" } } });
    let desc = KeyDescription::default();
    assert_eq!(
        code(&d, &desc, json!({ "revocations": revocations })),
        ErrorCode::Revoked
    );
    let suspended = json!({ "entries": { "0077": { "status": "SUSPENDED" } } });
    assert_eq!(
        code(&d, &desc, json!({ "revocations": suspended })),
        ErrorCode::Revoked
    );
    let other = json!({ "entries": { "78": { "status": "REVOKED" } } });
    verifier(&d, json!({ "revocations": other }))
        .verify_attestation(&d.attest(&desc), CHALLENGE, NOW)
        .unwrap();
}

#[test]
fn rejects_a_missing_chain_root() {
    let d = AndroidDevice::new();
    // Without the root's certificate the chain still anchors: the root signed the last one.
    let leaf = d.leaf(&d.key, &d.batch, &KeyDescription::default());
    let att = d.attest_chain(&[&leaf, &d.batch.der]);
    verifier(&d, json!({}))
        .verify_attestation(&att, CHALLENGE, NOW)
        .unwrap();
    // Without the batch certificate it doesn't.
    let att = d.attest_chain(&[&leaf]);
    assert_eq!(
        verifier(&d, json!({}))
            .verify_attestation(&att, CHALLENGE, NOW)
            .unwrap_err()
            .code,
        ErrorCode::UntrustedChain
    );
}

fn boot(locked: bool, state: u64, key: Vec<u8>) -> KeyDescription {
    KeyDescription {
        locked,
        boot_state: state,
        boot_key: key,
        ..KeyDescription::default()
    }
}

fn graphene_pixel_8() -> Vec<u8> {
    let hex = "cd7479653aa88208f9f03034810ef9b7b0af8a9d41e2000e458ac403a2acb233";
    (0..32)
        .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
        .collect()
}

#[test]
fn hardware_policy_accepts_any_boot_state() {
    let d = AndroidDevice::new();
    let v = verifier(&d, json!({}));
    for (locked, state) in [(false, 2), (true, 1), (false, 1), (true, 0), (false, 3)] {
        let key = v
            .verify_attestation(&d.attest(&boot(locked, state, vec![1; 32])), CHALLENGE, NOW)
            .unwrap();
        let expected = if locked && state == 0 {
            Policy::Stock
        } else {
            Policy::Hardware
        };
        assert_eq!(key.verdict.level, Some(expected), "{locked} {state}");
    }
}

#[test]
fn locked_policy_accepts_grapheneos_but_not_an_unknown_os() {
    let d = AndroidDevice::new();
    let policy = json!({ "policy": "locked" });
    let v = verifier(&d, policy.clone());
    let key = v
        .verify_attestation(
            &d.attest(&boot(true, 1, graphene_pixel_8())),
            CHALLENGE,
            NOW,
        )
        .unwrap();
    assert_eq!(key.verdict.level, Some(Policy::Locked));
    assert_eq!(key.verdict.boot_state, Some(BootState::SelfSigned));
    assert_eq!(
        key.verdict.known_os.as_deref(),
        Some("GrapheneOS (Pixel 8)")
    );

    assert_eq!(
        code(&d, &boot(true, 1, vec![9; 32]), policy.clone()),
        ErrorCode::BootState
    );
    assert_eq!(
        code(&d, &boot(false, 1, graphene_pixel_8()), policy.clone()),
        ErrorCode::BootState
    );
    assert_eq!(
        code(&d, &boot(false, 2, graphene_pixel_8()), policy.clone()),
        ErrorCode::BootState
    );
    // The maker's own OS passes too.
    v.verify_attestation(&d.attest(&boot(true, 0, vec![1; 32])), CHALLENGE, NOW)
        .unwrap();

    // Without the built-in list, GrapheneOS fails unless its key is configured.
    let off = json!({ "policy": "locked", "knownOsBootKeys": false });
    assert_eq!(
        code(&d, &boot(true, 1, graphene_pixel_8()), off),
        ErrorCode::BootState
    );
    let own = json!({
        "policy": "locked",
        "knownOsBootKeys": false,
        "bootKeys": [{ "key": "09".repeat(32), "name": "Our OS" }],
    });
    let key = verifier(&d, own)
        .verify_attestation(&d.attest(&boot(true, 1, vec![9; 32])), CHALLENGE, NOW)
        .unwrap();
    assert_eq!(key.verdict.known_os.as_deref(), Some("Our OS"));
}

#[test]
fn stock_policy_needs_verified_and_locked() {
    let d = AndroidDevice::new();
    let policy = json!({ "policy": "stock" });
    verifier(&d, policy.clone())
        .verify_attestation(&d.attest(&boot(true, 0, vec![1; 32])), CHALLENGE, NOW)
        .unwrap();
    assert_eq!(
        code(&d, &boot(true, 1, graphene_pixel_8()), policy.clone()),
        ErrorCode::BootState
    );
    assert_eq!(
        code(&d, &boot(false, 0, vec![1; 32]), policy),
        ErrorCode::BootState
    );
}

#[test]
fn minimum_patch_level() {
    let d = AndroidDevice::new();
    let old = KeyDescription {
        os_patch_level: 202_401,
        ..KeyDescription::default()
    };
    assert_eq!(
        code(&d, &old, json!({ "minOsPatchLevel": 202_501 })),
        ErrorCode::PatchLevel
    );
    verifier(&d, json!({ "minOsPatchLevel": 202_401 }))
        .verify_attestation(&d.attest(&old), CHALLENGE, NOW)
        .unwrap();
}

#[test]
fn rejects_unconfigured_platforms_and_versions() {
    let d = AndroidDevice::new();
    let v = Verifier::from_json("{}").unwrap();
    let err = v
        .verify_attestation(&d.attest(&KeyDescription::default()), CHALLENGE, NOW)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PlatformNotConfigured);
    let mut att = d.attest(&KeyDescription::default());
    att.v = 2;
    let err = verifier(&d, json!({}))
        .verify_attestation(&att, CHALLENGE, NOW)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Unsupported);
    let mut att = d.attest(&KeyDescription::default());
    att.attestation = "!!".into();
    let err = verifier(&d, json!({}))
        .verify_attestation(&att, CHALLENGE, NOW)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Malformed);
}

#[test]
fn rejects_bad_configuration() {
    for config in [
        json!({ "android": { "packageName": "", "signingCertDigests": ["00"] } }),
        json!({ "android": { "packageName": "a", "signingCertDigests": [] } }),
        json!({ "android": { "packageName": "a", "signingCertDigests": ["not a digest"] } }),
        json!({ "android": { "packageName": "a", "signingCertDigests": ["00"], "unknown": 1 } }),
        json!({ "roots": { "android": ["not a certificate"] } }),
        json!({ "ios": { "teamId": "", "bundleId": "b" } }),
    ] {
        let err = Verifier::from_json(&config.to_string()).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidConfig, "{config}");
    }
}

#[test]
fn assertions_verify_and_count_up() {
    let d = AndroidDevice::new();
    let mut key = verifier(&d, json!({}))
        .verify_attestation(&d.attest(&KeyDescription::default()), CHALLENGE, NOW)
        .unwrap();
    let body = b"POST /v1/reports\n{\"ok\":true}";
    let result = verify_assertion(&key, &d.assert(1, body), body).unwrap();
    assert_eq!(result.counter, 1);
    key.counter = result.counter;

    // The same assertion again, or an older counter: a replay.
    assert_eq!(
        verify_assertion(&key, &d.assert(1, body), body)
            .unwrap_err()
            .code,
        ErrorCode::CounterReplay
    );
    // Counters may skip.
    assert_eq!(
        verify_assertion(&key, &d.assert(5, body), body)
            .unwrap()
            .counter,
        5
    );
    // Other data than was signed.
    assert_eq!(
        verify_assertion(&key, &d.assert(6, body), b"something else")
            .unwrap_err()
            .code,
        ErrorCode::BadSignature
    );
    // A different counter than was signed.
    let mut a = d.assert(6, body);
    let mut blob = torso_attest::b64decode(&a.assertion).unwrap();
    blob[7] = 9;
    a.assertion = b64encode(&blob);
    assert_eq!(
        verify_assertion(&key, &a, body).unwrap_err().code,
        ErrorCode::BadSignature
    );
    // Another key's assertion.
    let other = AndroidDevice::new();
    let mut a = other.assert(7, body);
    assert_eq!(
        verify_assertion(&key, &a, body).unwrap_err().code,
        ErrorCode::WrongKey
    );
    a.key_id = key.key_id.clone();
    assert_eq!(
        verify_assertion(&key, &a, body).unwrap_err().code,
        ErrorCode::BadSignature
    );
    // Too short to hold a counter and a signature.
    let a = torso_attest::Assertion {
        v: 1,
        key_id: key.key_id.clone(),
        assertion: b64encode(&[0; 9]),
    };
    assert_eq!(
        verify_assertion(&key, &a, body).unwrap_err().code,
        ErrorCode::Malformed
    );
}

#[test]
fn registered_keys_round_trip_through_json() {
    let d = AndroidDevice::new();
    let key = verifier(&d, json!({}))
        .verify_attestation(&d.attest(&KeyDescription::default()), CHALLENGE, NOW)
        .unwrap();
    let text = serde_json::to_string(&key).unwrap();
    assert!(text.contains("\"platform\":\"android\""));
    assert!(text.contains("\"level\":\"stock\""));
    let back: torso_attest::RegisteredKey = serde_json::from_str(&text).unwrap();
    assert_eq!(back, key);
}
