//! Synthetic App Attest and Android Key Attestation, under test roots made here, so every check
//! can be failed on purpose. Real-device fixtures are in `fixtures/`.

#![allow(
    dead_code,
    clippy::unused_self,
    clippy::format_collect,
    reason = "test helpers: methods for grouping, readability over speed"
)]

use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, DistinguishedName, DnType, IsCa, Issuer,
    KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384, SerialNumber, SigningKey as _,
    date_time_ymd,
};
use sha2::{Digest as _, Sha256};
use torso_attest::{Assertion, Attestation, Platform, b64encode};

/// 2026-06-01T00:00:00Z: inside every synthetic certificate's validity.
pub const NOW: i64 = 1_780_272_000;

pub fn sha256(data: &[u8]) -> Vec<u8> {
    Sha256::digest(data).to_vec()
}

// ---------- DER writing ----------

pub fn tlv(tag: &[u8], content: &[u8]) -> Vec<u8> {
    let mut out = tag.to_vec();
    let len = content.len();
    if len < 0x80 {
        out.push(u8::try_from(len).unwrap());
    } else {
        let bytes: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|b| *b == 0)
            .collect();
        out.push(0x80 | u8::try_from(bytes.len()).unwrap());
        out.extend(bytes);
    }
    out.extend_from_slice(content);
    out
}

pub fn seq(items: &[Vec<u8>]) -> Vec<u8> {
    tlv(&[0x30], &items.concat())
}

pub fn set(items: &[Vec<u8>]) -> Vec<u8> {
    tlv(&[0x31], &items.concat())
}

pub fn int(v: u64) -> Vec<u8> {
    let mut bytes: Vec<u8> = v
        .to_be_bytes()
        .into_iter()
        .skip_while(|b| *b == 0)
        .collect();
    if bytes.first().is_none_or(|b| b & 0x80 != 0) {
        bytes.insert(0, 0);
    }
    tlv(&[0x02], &bytes)
}

pub fn enumerated(v: u64) -> Vec<u8> {
    let mut i = int(v);
    i[0] = 0x0A;
    i
}

pub fn octets(v: &[u8]) -> Vec<u8> {
    tlv(&[0x04], v)
}

pub fn boolean(v: bool) -> Vec<u8> {
    tlv(&[0x01], &[if v { 0xFF } else { 0x00 }])
}

/// `[n] EXPLICIT`, context class, constructed, with a high tag number where needed.
pub fn explicit(n: u32, inner: &[u8]) -> Vec<u8> {
    let tag = if n < 31 {
        vec![0xA0 | u8::try_from(n).unwrap()]
    } else {
        let mut groups = vec![u8::try_from(n & 0x7f).unwrap()];
        let mut rest = n >> 7;
        while rest > 0 {
            groups.push(0x80 | u8::try_from(rest & 0x7f).unwrap());
            rest >>= 7;
        }
        groups.reverse();
        let mut t = vec![0xBF];
        t.extend(groups);
        t
    };
    tlv(&tag, inner)
}

/// DER ECDSA signature → itself (rcgen already signs in DER).
pub fn sign_der(key: &KeyPair, message: &[u8]) -> Vec<u8> {
    key.sign(message).unwrap()
}

// ---------- PKI ----------

pub struct Ca {
    pub key: KeyPair,
    pub params: CertificateParams,
    pub der: Vec<u8>,
}

impl Ca {
    pub fn issuer(&self) -> Issuer<'_, &KeyPair> {
        Issuer::from_params(&self.params, &self.key)
    }

    pub fn pem(&self) -> String {
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64_std(&self.der)
        )
    }
}

fn base64_std(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

pub fn params(name: &str, ca: bool, serial: u64, years: (i32, i32)) -> CertificateParams {
    let mut p = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, name);
    p.distinguished_name = dn;
    p.serial_number = Some(SerialNumber::from(serial));
    p.not_before = date_time_ymd(years.0, 1, 1);
    p.not_after = date_time_ymd(years.1, 1, 1);
    if ca {
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    }
    p
}

pub fn root(name: &str) -> Ca {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let params = params(name, true, 1, (2020, 2040));
    let der = params.self_signed(&key).unwrap().der().to_vec();
    Ca { key, params, der }
}

pub fn intermediate(name: &str, parent: &Ca, serial: u64, years: (i32, i32)) -> Ca {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let params = params(name, true, serial, years);
    let der = params
        .signed_by(&key, &parent.issuer())
        .unwrap()
        .der()
        .to_vec();
    Ca { key, params, der }
}

pub fn p256() -> KeyPair {
    KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap()
}

// ---------- App Attest ----------

pub const TEAM: &str = "ABCDE12345";
pub const BUNDLE: &str = "dev.torso.attest.test";

pub struct AppleOptions {
    pub production: bool,
    pub app_id: String,
    pub challenge_in_nonce: Vec<u8>,
    pub counter: u32,
    pub credential_id: Option<Vec<u8>>,
}

impl Default for AppleOptions {
    fn default() -> Self {
        Self {
            production: true,
            app_id: format!("{TEAM}.{BUNDLE}"),
            challenge_in_nonce: b"server challenge".to_vec(),
            counter: 0,
            credential_id: None,
        }
    }
}

pub struct AppleDevice {
    pub root: Ca,
    pub ca: Ca,
    pub key: KeyPair,
    pub key_id: Vec<u8>,
}

impl AppleDevice {
    pub fn new() -> Self {
        let root = root("Test App Attestation Root CA");
        let ca = intermediate("Test App Attestation CA 1", &root, 2, (2020, 2035));
        let key = p256();
        let key_id = sha256(key.public_key_raw());
        Self {
            root,
            ca,
            key,
            key_id,
        }
    }

    pub fn auth_data(&self, rp: &str, counter: u32, production: bool, cred: &[u8]) -> Vec<u8> {
        let mut a = sha256(rp.as_bytes());
        a.push(0x40 | 0x01);
        a.extend(counter.to_be_bytes());
        a.extend_from_slice(if production {
            b"appattest\0\0\0\0\0\0\0"
        } else {
            b"appattestdevelop"
        });
        a.extend(u16::try_from(cred.len()).unwrap().to_be_bytes());
        a.extend_from_slice(cred);
        a
    }

    pub fn attest(&self, o: &AppleOptions) -> Attestation {
        let cred = o
            .credential_id
            .clone()
            .unwrap_or_else(|| self.key_id.clone());
        let auth = self.auth_data(&o.app_id, o.counter, o.production, &cred);
        let mut n = auth.clone();
        n.extend(sha256(&o.challenge_in_nonce));
        let nonce = sha256(&n);
        let mut p = params("leaf", false, 3, (2025, 2027));
        p.custom_extensions.push(CustomExtension::from_oid_content(
            &[1, 2, 840, 113_635, 100, 8, 2],
            seq(&[explicit(1, &octets(&nonce))]),
        ));
        let leaf = p
            .signed_by(&self.key, &self.ca.issuer())
            .unwrap()
            .der()
            .to_vec();
        let object = cbor_map(vec![
            ("fmt", ciborium::Value::Text("apple-appattest".into())),
            (
                "attStmt",
                ciborium::Value::Map(vec![
                    (
                        ciborium::Value::Text("x5c".into()),
                        ciborium::Value::Array(vec![
                            ciborium::Value::Bytes(leaf),
                            ciborium::Value::Bytes(self.ca.der.clone()),
                        ]),
                    ),
                    (
                        ciborium::Value::Text("receipt".into()),
                        ciborium::Value::Bytes(b"receipt".to_vec()),
                    ),
                ]),
            ),
            ("authData", ciborium::Value::Bytes(auth)),
        ]);
        Attestation {
            v: 1,
            platform: Platform::Ios,
            key_id: b64encode(&self.key_id),
            attestation: b64encode(&object),
        }
    }

    pub fn assert(&self, rp: &str, counter: u32, client_data: &[u8]) -> Assertion {
        let mut auth = sha256(rp.as_bytes());
        auth.push(0x01);
        auth.extend(counter.to_be_bytes());
        let mut n = auth.clone();
        n.extend(sha256(client_data));
        let nonce = sha256(&n);
        // App Attest signs the nonce with ES256, so the nonce is hashed once more.
        let signature = sign_der(&self.key, &nonce);
        let object = cbor_map(vec![
            ("signature", ciborium::Value::Bytes(signature)),
            ("authenticatorData", ciborium::Value::Bytes(auth)),
        ]);
        Assertion {
            v: 1,
            key_id: b64encode(&self.key_id),
            assertion: b64encode(&object),
        }
    }

    pub fn config(&self, allow_development: bool) -> String {
        serde_json::json!({
            "ios": { "teamId": TEAM, "bundleId": BUNDLE, "allowDevelopment": allow_development },
            "roots": { "apple": [self.root.pem()] },
        })
        .to_string()
    }
}

fn cbor_map(entries: Vec<(&str, ciborium::Value)>) -> Vec<u8> {
    let value = ciborium::Value::Map(
        entries
            .into_iter()
            .map(|(k, v)| (ciborium::Value::Text(k.into()), v))
            .collect(),
    );
    let mut out = Vec::new();
    ciborium::into_writer(&value, &mut out).unwrap();
    out
}

// ---------- Android ----------

pub const PACKAGE: &str = "dev.torso.attest.test";
pub const SIGNER: [u8; 32] = [0x11; 32];

/// The fields of a synthetic key description.
#[derive(Clone)]
pub struct KeyDescription {
    pub attestation_level: u64,
    pub key_mint_level: u64,
    pub challenge: Vec<u8>,
    pub packages: Vec<String>,
    pub digests: Vec<Vec<u8>>,
    pub origin: u64,
    pub algorithm: u64,
    pub boot_key: Vec<u8>,
    pub locked: bool,
    /// 0 verified, 1 self-signed, 2 unverified, 3 failed.
    pub boot_state: u64,
    pub os_patch_level: u64,
    /// Hardware-enforced tags to leave out.
    pub omit_hardware: Vec<u32>,
}

impl Default for KeyDescription {
    fn default() -> Self {
        Self {
            attestation_level: 1,
            key_mint_level: 1,
            challenge: b"server challenge".to_vec(),
            packages: vec![PACKAGE.to_owned()],
            digests: vec![SIGNER.to_vec()],
            origin: 0,
            algorithm: 3,
            boot_key: vec![0xAB; 32],
            locked: true,
            boot_state: 0,
            os_patch_level: 202_605,
            omit_hardware: Vec::new(),
        }
    }
}

impl KeyDescription {
    pub fn der(&self) -> Vec<u8> {
        let app_id = seq(&[
            set(&self
                .packages
                .iter()
                .map(|p| seq(&[octets(p.as_bytes()), int(1)]))
                .collect::<Vec<_>>()),
            set(&self.digests.iter().map(|d| octets(d)).collect::<Vec<_>>()),
        ]);
        let software = seq(&[explicit(709, &octets(&app_id))]);
        let keep = |tag: u32, value: Vec<u8>| {
            (!self.omit_hardware.contains(&tag)).then(|| explicit(tag, &value))
        };
        let key_tags: Vec<Vec<u8>> = [
            keep(1, set(&[int(2)])),
            keep(2, int(self.algorithm)),
            keep(3, int(256)),
            keep(10, int(1)),
            keep(702, int(self.origin)),
        ]
        .into_iter()
        .flatten()
        .collect();
        let hardware = seq(&[
            key_tags.concat(),
            explicit(
                704,
                &seq(&[
                    octets(&self.boot_key),
                    boolean(self.locked),
                    enumerated(self.boot_state),
                    octets(&[0x22; 32]),
                ]),
            ),
            explicit(705, &int(160_000)),
            explicit(706, &int(self.os_patch_level)),
            explicit(718, &int(20_260_505)),
            explicit(719, &int(20_260_505)),
        ]);
        seq(&[
            int(400),
            enumerated(self.attestation_level),
            int(400),
            enumerated(self.key_mint_level),
            octets(&self.challenge),
            octets(&[]),
            software,
            hardware,
        ])
    }
}

const KEY_DESCRIPTION_OID: &[u64] = &[1, 3, 6, 1, 4, 1, 11129, 2, 1, 17];

pub struct AndroidDevice {
    pub root: Ca,
    pub batch: Ca,
    pub key: KeyPair,
    pub key_id: Vec<u8>,
}

impl AndroidDevice {
    pub fn new() -> Self {
        let root = root("Test Key Attestation Root");
        let batch = intermediate("Test TEE batch", &root, 0x77, (2020, 2035));
        let key = p256();
        let key_id = sha256(key.public_key_raw());
        Self {
            root,
            batch,
            key,
            key_id,
        }
    }

    /// The leaf for `key`, issued by `issuer`, with this key description.
    pub fn leaf(&self, key: &KeyPair, issuer: &Ca, desc: &KeyDescription) -> Vec<u8> {
        let mut p = params("Android Keystore Key", false, 1, (1970, 2106));
        p.custom_extensions.push(CustomExtension::from_oid_content(
            KEY_DESCRIPTION_OID,
            desc.der(),
        ));
        p.signed_by(key, &issuer.issuer()).unwrap().der().to_vec()
    }

    pub fn attest_chain(&self, chain: &[&[u8]]) -> Attestation {
        Attestation {
            v: 1,
            platform: Platform::Android,
            key_id: b64encode(&self.key_id),
            attestation: b64encode(&chain.concat()),
        }
    }

    pub fn attest(&self, desc: &KeyDescription) -> Attestation {
        let leaf = self.leaf(&self.key, &self.batch, desc);
        self.attest_chain(&[&leaf, &self.batch.der, &self.root.der])
    }

    pub fn assert(&self, counter: u64, client_data: &[u8]) -> Assertion {
        let message = torso_attest::android_assertion_message(counter, client_data);
        let mut blob = counter.to_be_bytes().to_vec();
        blob.extend(sign_der(&self.key, &message));
        Assertion {
            v: 1,
            key_id: b64encode(&self.key_id),
            assertion: b64encode(&blob),
        }
    }

    pub fn config(&self, extra: serde_json::Value) -> String {
        let mut android = serde_json::json!({
            "packageName": PACKAGE,
            "signingCertDigests": [hex(&SIGNER)],
        });
        if let serde_json::Value::Object(m) = extra {
            for (k, v) in m {
                android[k] = v;
            }
        }
        serde_json::json!({ "android": android, "roots": { "android": [self.root.pem()] } })
            .to_string()
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}:"))
        .collect::<String>()
        .trim_end_matches(':')
        .to_owned()
}
