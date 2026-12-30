//! App Attest against synthetic attestations: every rejection path.

mod common;

use common::{AppleDevice, AppleOptions, BUNDLE, NOW, TEAM};
use torso_attest::{
    Environment, ErrorCode, Platform, SecurityLevel, Verifier, b64encode, verify_assertion,
};

const CHALLENGE: &[u8] = b"server challenge";

fn verify(
    d: &AppleDevice,
    o: &AppleOptions,
    allow_dev: bool,
) -> torso_attest::Result<torso_attest::RegisteredKey> {
    Verifier::from_json(&d.config(allow_dev))
        .unwrap()
        .verify_attestation(&d.attest(o), CHALLENGE, NOW)
}

#[test]
fn accepts_a_production_key() {
    let d = AppleDevice::new();
    let key = verify(&d, &AppleOptions::default(), false).unwrap();
    assert_eq!(key.platform, Platform::Ios);
    assert_eq!(key.app_id, format!("{TEAM}.{BUNDLE}"));
    assert_eq!(key.key_id, b64encode(&d.key_id));
    assert_eq!(key.public_key, b64encode(d.key.public_key_raw()));
    assert_eq!(key.counter, 0);
    assert_eq!(key.receipt.as_deref(), Some(&*b64encode(b"receipt")));
    assert_eq!(key.verdict.security_level, SecurityLevel::SecureEnclave);
    assert_eq!(key.verdict.environment, Some(Environment::Production));
    assert_eq!(key.verdict.level, None);
}

#[test]
fn development_keys_only_when_allowed() {
    let d = AppleDevice::new();
    let dev = AppleOptions {
        production: false,
        ..AppleOptions::default()
    };
    assert_eq!(
        verify(&d, &dev, false).unwrap_err().code,
        ErrorCode::DevelopmentEnvironment
    );
    let key = verify(&d, &dev, true).unwrap();
    assert_eq!(key.verdict.environment, Some(Environment::Development));
}

#[test]
fn rejects_the_wrong_challenge() {
    let d = AppleDevice::new();
    let o = AppleOptions {
        challenge_in_nonce: b"another challenge".to_vec(),
        ..AppleOptions::default()
    };
    assert_eq!(
        verify(&d, &o, false).unwrap_err().code,
        ErrorCode::ChallengeMismatch
    );
}

#[test]
fn rejects_another_app() {
    let d = AppleDevice::new();
    let o = AppleOptions {
        app_id: format!("{TEAM}.com.example.other"),
        ..AppleOptions::default()
    };
    assert_eq!(verify(&d, &o, false).unwrap_err().code, ErrorCode::WrongApp);
}

#[test]
fn rejects_a_mismatched_key_id() {
    let d = AppleDevice::new();
    let mut att = d.attest(&AppleOptions::default());
    att.key_id = b64encode(&[3; 32]);
    let err = Verifier::from_json(&d.config(false))
        .unwrap()
        .verify_attestation(&att, CHALLENGE, NOW)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::KeyIdMismatch);
    let o = AppleOptions {
        credential_id: Some(vec![4; 32]),
        ..AppleOptions::default()
    };
    assert_eq!(
        verify(&d, &o, false).unwrap_err().code,
        ErrorCode::KeyIdMismatch
    );
}

#[test]
fn rejects_a_used_key() {
    let d = AppleDevice::new();
    let o = AppleOptions {
        counter: 1,
        ..AppleOptions::default()
    };
    assert_eq!(
        verify(&d, &o, false).unwrap_err().code,
        ErrorCode::Malformed
    );
}

#[test]
fn rejects_a_chain_to_another_root() {
    let d = AppleDevice::new();
    // The pinned Apple root, not this test root.
    let v = Verifier::from_json(
        &serde_json::json!({ "ios": { "teamId": TEAM, "bundleId": BUNDLE } }).to_string(),
    )
    .unwrap();
    let err = v
        .verify_attestation(&d.attest(&AppleOptions::default()), CHALLENGE, NOW)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::UntrustedChain);
}

#[test]
fn rejects_outside_the_validity_period() {
    let d = AppleDevice::new();
    let err = Verifier::from_json(&d.config(false))
        .unwrap()
        .verify_attestation(
            &d.attest(&AppleOptions::default()),
            CHALLENGE,
            1_900_000_000,
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Expired);
}

#[test]
fn rejects_other_formats_and_garbage() {
    let d = AppleDevice::new();
    let v = Verifier::from_json(&d.config(false)).unwrap();
    let mut att = d.attest(&AppleOptions::default());
    att.attestation = b64encode(b"not cbor");
    assert_eq!(
        v.verify_attestation(&att, CHALLENGE, NOW).unwrap_err().code,
        ErrorCode::Malformed
    );
    att.key_id = b64encode(&[1; 16]);
    assert_eq!(
        v.verify_attestation(&att, CHALLENGE, NOW).unwrap_err().code,
        ErrorCode::Malformed
    );
    let android_only = Verifier::from_json("{}").unwrap();
    assert_eq!(
        android_only
            .verify_attestation(&d.attest(&AppleOptions::default()), CHALLENGE, NOW)
            .unwrap_err()
            .code,
        ErrorCode::PlatformNotConfigured
    );
}

#[test]
fn assertions_verify_and_count_up() {
    let d = AppleDevice::new();
    let mut key = verify(&d, &AppleOptions::default(), false).unwrap();
    let app = format!("{TEAM}.{BUNDLE}");
    let body = b"POST /v1/reports\n{}";
    let r = verify_assertion(&key, &d.assert(&app, 1, body), body).unwrap();
    assert_eq!(r.counter, 1);
    key.counter = r.counter;
    assert_eq!(
        verify_assertion(&key, &d.assert(&app, 1, body), body)
            .unwrap_err()
            .code,
        ErrorCode::CounterReplay
    );
    assert_eq!(
        verify_assertion(&key, &d.assert(&app, 0, body), body)
            .unwrap_err()
            .code,
        ErrorCode::CounterReplay
    );
    assert_eq!(
        verify_assertion(&key, &d.assert(&app, 2, body), b"other")
            .unwrap_err()
            .code,
        ErrorCode::BadSignature
    );
    assert_eq!(
        verify_assertion(&key, &d.assert("OTHER.app", 2, body), body)
            .unwrap_err()
            .code,
        ErrorCode::WrongApp
    );
    let other = AppleDevice::new();
    let mut a = other.assert(&app, 2, body);
    assert_eq!(
        verify_assertion(&key, &a, body).unwrap_err().code,
        ErrorCode::WrongKey
    );
    a.key_id = key.key_id.clone();
    assert_eq!(
        verify_assertion(&key, &a, body).unwrap_err().code,
        ErrorCode::BadSignature
    );
    assert_eq!(
        verify_assertion(&key, &d.assert(&app, 2, body), body)
            .unwrap()
            .counter,
        2
    );
}
