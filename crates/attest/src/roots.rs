//! The pinned trust anchors and the allowlist of alternative operating systems.
//!
//! Each root is pinned by certificate, but matched by public key: Google has re-issued its RSA
//! root with the same key (2016, 2019, 2022), and chains in the field end with any of them.

use crate::x509::Root;

/// Apple App Attestation Root CA (P-384), from
/// <https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem>.
/// SHA-256 fingerprint `1CB9823BA28BA6AD2D33A006941DE2AE4F513EF1D4E831B9F7E0FA7B6242C932`.
pub const APPLE_APP_ATTESTATION_ROOT_CA: &str =
    include_str!("../roots/apple-app-attestation-root-ca.pem");

/// Google's hardware attestation root (RSA 4096, `serialNumber=f92009e853b6b045`), the 2022
/// issue, from <https://android.googleapis.com/attestation/root>. SHA-256 fingerprint
/// `CEDB1CB6DC896AE5EC797348BCE9286753C2B38EE71CE0FBE34A9A1248800DFC`. Devices provisioned before
/// 2026 chain to this key.
pub const GOOGLE_HARDWARE_ATTESTATION_ROOT_RSA: &str =
    include_str!("../roots/google-hardware-attestation-root-rsa.pem");

/// Google's ECDSA P-384 root introduced in 2025 (`CN=Key Attestation CA1`), from
/// <https://android.googleapis.com/attestation/root>. SHA-256 fingerprint
/// `6D9DB4CE6C5C0B293166D08986E05774A8776CEB525D9E4329520DE12BA4BCC0`. Remotely provisioned keys
/// move to this root from 2026.
pub const GOOGLE_KEY_ATTESTATION_CA1: &str =
    include_str!("../roots/google-key-attestation-ca1.pem");

pub(crate) fn apple_defaults() -> Vec<Root> {
    vec![root(
        "apple-app-attestation-root-ca",
        APPLE_APP_ATTESTATION_ROOT_CA,
    )]
}

pub(crate) fn android_defaults() -> Vec<Root> {
    vec![
        root(
            "google-hardware-attestation-root-rsa",
            GOOGLE_HARDWARE_ATTESTATION_ROOT_RSA,
        ),
        root("google-key-attestation-ca1", GOOGLE_KEY_ATTESTATION_CA1),
    ]
}

fn root(name: &str, pem: &str) -> Root {
    Root {
        name: name.to_owned(),
        der: crate::x509::pem_or_der(pem).expect("pinned roots are valid PEM"),
    }
}

/// A verified boot key the `locked` policy accepts alongside the maker's own.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BootKey {
    /// The `verifiedBootKey` digest as hex (any case; colons and spaces are ignored).
    pub key: String,
    /// Who signs that OS, for the verdict's `knownOs`, such as `GrapheneOS (Pixel 8)`.
    pub name: String,
}

/// GrapheneOS's official verified boot key fingerprints, one per device, from
/// <https://grapheneos.org/articles/attestation-compatibility-guide>. Cross-checked against the
/// signed <https://grapheneos.org/attestation.json> (timestamp 1776709772; OpenSSH signature
/// verified with <https://grapheneos.org/allowed_signers>) on 2026-12-07. GrapheneOS adds devices
/// regularly: refresh this list from that file, or pass new keys in the configuration's
/// `bootKeys` meanwhile.
pub const GRAPHENEOS_BOOT_KEYS: &[(&str, &str)] = &[
    (
        "d8f879d10419eddc9fcda6280718be763f6bf12299e1f72df3ea8ad8a8eb7f80",
        "Pixel 10a",
    ),
    (
        "55a2d44103e56d5ec65496399c417987ba77730e6488fc60ba058d09fc3caee3",
        "Pixel 10 Pro Fold",
    ),
    (
        "141d7fc32af7958a416f2661b37cf6f27bfb376fb5ce616aeaa27a82c7a04f74",
        "Pixel 10 Pro XL",
    ),
    (
        "4e8ee8f717754052198ca6d2d3aaa232e2461b4293c0d6f297e519cc778de093",
        "Pixel 10 Pro",
    ),
    (
        "3f7415ea26f5df5b14ea6d153256071a7a1af9ce7b0970b7311cc463c7ea02c7",
        "Pixel 10",
    ),
    (
        "0508de44ee00bfb49ece32c418af1896391abde0f05b64f41bc9a2dfb589445b",
        "Pixel 9a",
    ),
    (
        "af4d2c6e62be0fec54f0271b9776ff061dd8392d9f51cf6ab1551d346679e24c",
        "Pixel 9 Pro Fold",
    ),
    (
        "55d3c2323db91bb91f20d38d015e85112d038f6b6b5738fe352c1a80dba57023",
        "Pixel 9 Pro XL",
    ),
    (
        "f729cab861da1b83fdfab402fc9480758f2ae78ee0b61c1f2137dd1ab7076e86",
        "Pixel 9 Pro",
    ),
    (
        "9e6a8f3e0d761a780179f93acd5721ba1ab7c8c537c7761073c0a754b0e932de",
        "Pixel 9",
    ),
    (
        "096b8bd6d44527a24ac1564b308839f67e78202185cbff9cfdcb10e63250bc5e",
        "Pixel 8a",
    ),
    (
        "896db2d09d84e1d6bb747002b8a114950b946e5825772a9d48ba7eb01d118c1c",
        "Pixel 8 Pro",
    ),
    (
        "cd7479653aa88208f9f03034810ef9b7b0af8a9d41e2000e458ac403a2acb233",
        "Pixel 8",
    ),
    (
        "ee0c9dfef6f55a878538b0dbf7e78e3bc3f1a13c8c44839b095fe26dd5fe2842",
        "Pixel Fold",
    ),
    (
        "94df136e6c6aa08dc26580af46f36419b5f9baf46039db076f5295b91aaff230",
        "Pixel Tablet",
    ),
    (
        "508d75dea10c5cbc3e7632260fc0b59f6055a8a49dd84e693b6d8899edbb01e4",
        "Pixel 7a",
    ),
    (
        "bc1c0dd95664604382bb888412026422742eb333071ea0b2d19036217d49182f",
        "Pixel 7 Pro",
    ),
    (
        "3efe5392be3ac38afb894d13de639e521675e62571a8a9b3ef9fc8c44fd17fa1",
        "Pixel 7",
    ),
    (
        "08c860350a9600692d10c8512f7b8e80707757468e8fbfeea2a870c0a83d6031",
        "Pixel 6a",
    ),
    (
        "439b76524d94c40652ce1bf0d8243773c634d2f99ba3160d8d02aa5e29ff925c",
        "Pixel 6 Pro",
    ),
    (
        "f0a890375d1405e62ebfd87e8d3f475f948ef031bbf9ddd516d5f600a23677e8",
        "Pixel 6",
    ),
];

/// [`GRAPHENEOS_BOOT_KEYS`] as [`BootKey`]s.
pub fn known_os_boot_keys() -> Vec<BootKey> {
    GRAPHENEOS_BOOT_KEYS
        .iter()
        .map(|(key, device)| BootKey {
            key: (*key).to_owned(),
            name: format!("GrapheneOS ({device})"),
        })
        .collect()
}

/// Lowercase hex without separators.
pub(crate) fn normalise_hex(text: &str) -> String {
    text.chars()
        .filter(|c| !matches!(c, ':' | ' ' | '-'))
        .collect::<String>()
        .to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::x509::Cert;

    #[test]
    fn pinned_roots_parse() {
        for root in apple_defaults().iter().chain(android_defaults().iter()) {
            let cert = Cert::parse(&root.der).unwrap();
            cert.verify_signed_by(&cert.key).unwrap();
        }
    }

    #[test]
    fn boot_keys_are_sha256_hex() {
        for (key, _) in GRAPHENEOS_BOOT_KEYS {
            assert_eq!(key.len(), 64);
            assert!(
                key.bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            );
        }
    }
}
