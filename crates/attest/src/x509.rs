//! Just enough X.509: the fields attestation needs, signature checks and chain building.
//!
//! Parsed by hand over [`crate::der`] rather than with a strict RFC 5280 parser: attestation
//! chains from real Android devices carry oddities (leaf validity from 1970 to 2106, unusual
//! serial numbers, names that don't match byte for byte) that a strict profile rejects. What
//! matters is checked strictly: every signature, the trust anchor, and validity where it means
//! something.

use p256::ecdsa::signature::hazmat::PrehashVerifier as _;
use sha2::{Digest as _, Sha256, Sha384, Sha512};

use crate::der::{self, Class, Reader, Tlv};
use crate::error::{Error, ErrorCode, Result};

/// DER contents of the object identifiers used here.
pub(crate) mod oid {
    pub const EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
    pub const P256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
    pub const P384: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x22];
    pub const RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
    pub const RSA_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];
    pub const RSA_SHA384: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C];
    pub const RSA_SHA512: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D];
    pub const ECDSA_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
    pub const ECDSA_SHA384: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03];
    pub const ECDSA_SHA512: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x04];
    /// Android's key description extension, 1.3.6.1.4.1.11129.2.1.17.
    pub const ANDROID_KEY_DESCRIPTION: &[u8] =
        &[0x2B, 0x06, 0x01, 0x04, 0x01, 0xD6, 0x79, 0x02, 0x01, 0x11];
    /// Apple App Attest's nonce extension, 1.2.840.113635.100.8.2.
    pub const APPLE_NONCE: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x63, 0x64, 0x08, 0x02];
    /// basicConstraints, 2.5.29.19.
    pub const BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13];
    /// keyUsage, 2.5.29.15.
    pub const KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x0F];
}

/// A certificate's signature algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SigAlg {
    EcdsaSha256,
    EcdsaSha384,
    EcdsaSha512,
    RsaSha256,
    RsaSha384,
    RsaSha512,
}

/// The kind of a certificate's public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyAlg {
    P256,
    P384,
    Rsa,
    Other,
}

/// A certificate's subject public key.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PublicKey<'a> {
    pub alg: KeyAlg,
    /// The `BIT STRING` contents: an EC point (SEC1) or an `RSAPublicKey`.
    pub bits: &'a [u8],
    /// The whole `SubjectPublicKeyInfo`, which identifies the key.
    pub spki: &'a [u8],
}

/// One extension.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Extension<'a> {
    pub oid: &'a [u8],
    pub value: &'a [u8],
}

/// A parsed certificate, borrowing from its DER.
#[derive(Debug, Clone)]
pub(crate) struct Cert<'a> {
    pub tbs: &'a [u8],
    pub sig_alg: Option<SigAlg>,
    pub signature: &'a [u8],
    /// The serial number's content bytes (with any sign padding).
    pub serial: &'a [u8],
    pub not_before: i64,
    pub not_after: i64,
    pub key: PublicKey<'a>,
    pub extensions: Vec<Extension<'a>>,
}

impl<'a> Cert<'a> {
    pub fn parse(raw: &'a [u8]) -> Result<Self> {
        let cert = der::parse_one(raw, "certificate")?.expect(der::SEQUENCE, "certificate")?;
        let mut outer = cert.reader();
        let tbs = outer
            .read("tbsCertificate")?
            .expect(der::SEQUENCE, "tbsCertificate")?;
        let sig_alg = algorithm(&outer.read("signatureAlgorithm")?)?;
        let signature = outer.read("signature")?.bits("signature")?;

        let mut fields = tbs.reader();
        // [0] EXPLICIT version, absent for v1.
        if fields
            .peek()
            .is_some_and(|f| f.class == Class::Context && f.tag == 0)
        {
            fields.read("version")?;
        }
        let serial = fields
            .read("serialNumber")?
            .expect(der::INTEGER, "serialNumber")?
            .value;
        fields.read("signature")?;
        fields.read("issuer")?;
        let validity = fields.read("validity")?.expect(der::SEQUENCE, "validity")?;
        let mut times = validity.reader();
        let not_before = der::time(&times.read("notBefore")?, "notBefore")?;
        let not_after = der::time(&times.read("notAfter")?, "notAfter")?;
        fields.read("subject")?;
        let spki = fields
            .read("subjectPublicKeyInfo")?
            .expect(der::SEQUENCE, "subjectPublicKeyInfo")?;
        let key = public_key(&spki)?;

        let mut extensions = Vec::new();
        while !fields.is_empty() {
            let field = fields.read("tbsCertificate field")?;
            if field.class == Class::Context && field.tag == 3 {
                let list = der::parse_one(field.value, "extensions")?
                    .expect(der::SEQUENCE, "extensions")?;
                let mut list_reader = list.reader();
                while !list_reader.is_empty() {
                    let ext = list_reader
                        .read("extension")?
                        .expect(der::SEQUENCE, "extension")?;
                    let mut parts = ext.reader();
                    let oid = parts.read("extnID")?.expect(der::OID, "extnID")?.value;
                    let mut value = parts.read("extnValue")?;
                    if value.is(der::BOOLEAN) {
                        value = parts.read("extnValue")?;
                    }
                    extensions.push(Extension {
                        oid,
                        value: value.octets("extnValue")?,
                    });
                }
            }
        }

        Ok(Self {
            tbs: tbs.raw,
            sig_alg,
            signature,
            serial,
            not_before,
            not_after,
            key,
            extensions,
        })
    }

    /// The value of the extension `oid`, if present.
    pub fn extension(&self, oid: &[u8]) -> Option<&'a [u8]> {
        self.extensions
            .iter()
            .find(|e| e.oid == oid)
            .map(|e| e.value)
    }

    pub fn valid_at(&self, now: i64) -> bool {
        self.not_before <= now && now <= self.not_after
    }

    /// The serial number as lowercase hex without leading zeros: how Google's revocation list
    /// names certificates.
    pub fn serial_hex(&self) -> String {
        let s = der::hex(der::strip_leading_zeros(self.serial));
        let s = s.trim_start_matches('0');
        if s.is_empty() {
            "0".to_owned()
        } else {
            s.to_owned()
        }
    }

    /// Whether this certificate may sign others. Only an explicit "no" counts against it (a
    /// basicConstraints without `cA`, or a keyUsage without keyCertSign): some real attestation
    /// intermediates carry neither extension. Unreadable extensions count as "no".
    pub fn may_sign_certificates(&self) -> bool {
        if let Some(value) = self.extension(oid::BASIC_CONSTRAINTS) {
            let is_ca = der::parse_one(value, "basicConstraints")
                .and_then(|t| t.expect(der::SEQUENCE, "basicConstraints"))
                .and_then(|t| match t.reader().peek() {
                    Some(first) if first.is(der::BOOLEAN) => first.boolean("cA"),
                    _ => Ok(false),
                });
            if !matches!(is_ca, Ok(true)) {
                return false;
            }
        }
        if let Some(value) = self.extension(oid::KEY_USAGE) {
            // A BIT STRING: the unused-bits count, then keyCertSign is bit 5 of the first byte.
            let cert_sign = der::parse_one(value, "keyUsage")
                .and_then(|t| t.expect(der::BIT_STRING, "keyUsage"))
                .is_ok_and(|t| t.value.get(1).is_some_and(|b| b & 0x04 != 0));
            if !cert_sign {
                return false;
            }
        }
        true
    }

    /// Checks that `issuer` signed this certificate.
    pub fn verify_signed_by(&self, issuer: &PublicKey<'_>) -> Result<()> {
        let alg = self.sig_alg.ok_or_else(|| {
            Error::new(
                ErrorCode::UntrustedChain,
                "unsupported certificate signature algorithm",
            )
        })?;
        if verify(issuer, alg, self.tbs, self.signature) {
            Ok(())
        } else {
            Err(Error::new(
                ErrorCode::UntrustedChain,
                "a certificate's signature doesn't verify against its issuer",
            ))
        }
    }
}

fn algorithm(tlv: &Tlv<'_>) -> Result<Option<SigAlg>> {
    let mut r = tlv.expect(der::SEQUENCE, "algorithm")?.reader();
    let oid = r.read("algorithm")?.expect(der::OID, "algorithm")?.value;
    Ok(match oid {
        oid::ECDSA_SHA256 => Some(SigAlg::EcdsaSha256),
        oid::ECDSA_SHA384 => Some(SigAlg::EcdsaSha384),
        oid::ECDSA_SHA512 => Some(SigAlg::EcdsaSha512),
        oid::RSA_SHA256 => Some(SigAlg::RsaSha256),
        oid::RSA_SHA384 => Some(SigAlg::RsaSha384),
        oid::RSA_SHA512 => Some(SigAlg::RsaSha512),
        _ => None,
    })
}

fn public_key<'a>(spki: &Tlv<'a>) -> Result<PublicKey<'a>> {
    let mut r = spki.reader();
    let alg = r.read("algorithm")?.expect(der::SEQUENCE, "algorithm")?;
    let bits = r.read("subjectPublicKey")?.bits("subjectPublicKey")?;
    let mut a = alg.reader();
    let oid = a.read("algorithm")?.expect(der::OID, "algorithm")?.value;
    let kind = match oid {
        oid::EC_PUBLIC_KEY => match a.read("curve").ok().filter(|c| c.is(der::OID)) {
            Some(c) if c.value == oid::P256 => KeyAlg::P256,
            Some(c) if c.value == oid::P384 => KeyAlg::P384,
            _ => KeyAlg::Other,
        },
        oid::RSA => KeyAlg::Rsa,
        _ => KeyAlg::Other,
    };
    Ok(PublicKey {
        alg: kind,
        bits,
        spki: spki.raw,
    })
}

/// Verifies `signature` over `message` with `key` under `alg`. False on any mismatch or
/// malformed input.
pub(crate) fn verify(key: &PublicKey<'_>, alg: SigAlg, message: &[u8], signature: &[u8]) -> bool {
    let digest: Vec<u8> = match alg {
        SigAlg::EcdsaSha256 | SigAlg::RsaSha256 => Sha256::digest(message).to_vec(),
        SigAlg::EcdsaSha384 | SigAlg::RsaSha384 => Sha384::digest(message).to_vec(),
        SigAlg::EcdsaSha512 | SigAlg::RsaSha512 => Sha512::digest(message).to_vec(),
    };
    match (key.alg, alg) {
        (KeyAlg::P256, SigAlg::EcdsaSha256 | SigAlg::EcdsaSha384 | SigAlg::EcdsaSha512) => {
            let Ok(k) = p256::ecdsa::VerifyingKey::from_sec1_bytes(key.bits) else {
                return false;
            };
            let Some(sig) = ecdsa_raw(signature, 32)
                .and_then(|raw| p256::ecdsa::Signature::from_slice(&raw).ok())
            else {
                return false;
            };
            k.verify_prehash(&digest, &sig).is_ok()
        }
        (KeyAlg::P384, SigAlg::EcdsaSha256 | SigAlg::EcdsaSha384 | SigAlg::EcdsaSha512) => {
            let Ok(k) = p384::ecdsa::VerifyingKey::from_sec1_bytes(key.bits) else {
                return false;
            };
            let Some(sig) = ecdsa_raw(signature, 48)
                .and_then(|raw| p384::ecdsa::Signature::from_slice(&raw).ok())
            else {
                return false;
            };
            k.verify_prehash(&digest, &sig).is_ok()
        }
        (KeyAlg::Rsa, SigAlg::RsaSha256 | SigAlg::RsaSha384 | SigAlg::RsaSha512) => {
            verify_rsa(key.bits, alg, &digest, signature)
        }
        _ => false,
    }
}

fn verify_rsa(bits: &[u8], alg: SigAlg, digest: &[u8], signature: &[u8]) -> bool {
    let parsed = (|| -> Result<rsa::PublicKey> {
        let seq = der::parse_one(bits, "RSAPublicKey")?.expect(der::SEQUENCE, "RSAPublicKey")?;
        let mut r = seq.reader();
        let n = r.read("modulus")?.expect(der::INTEGER, "modulus")?.value;
        let e = r.read("exponent")?.expect(der::INTEGER, "exponent")?.value;
        rsa::PublicKey::new(
            rsa::BoxedUint::from_be_slice_vartime(der::strip_leading_zeros(n)),
            rsa::BoxedUint::from_be_slice_vartime(der::strip_leading_zeros(e)),
        )
        .map_err(|e| Error::malformed(format!("RSA key: {e}")))
    })();
    let Ok(key) = parsed else {
        return false;
    };
    let Ok(sig) = rsa::pkcs1v15::Signature::try_from(signature) else {
        return false;
    };
    match alg {
        SigAlg::RsaSha256 => rsa::pkcs1v15::VerifyingKey::<Sha256>::new(key)
            .verify_prehash(digest, &sig)
            .is_ok(),
        SigAlg::RsaSha384 => rsa::pkcs1v15::VerifyingKey::<Sha384>::new(key)
            .verify_prehash(digest, &sig)
            .is_ok(),
        SigAlg::RsaSha512 => rsa::pkcs1v15::VerifyingKey::<Sha512>::new(key)
            .verify_prehash(digest, &sig)
            .is_ok(),
        _ => false,
    }
}

/// A DER `Ecdsa-Sig-Value` (`SEQUENCE { r INTEGER, s INTEGER }`) as fixed-width `r ‖ s`.
pub(crate) fn ecdsa_raw(der_sig: &[u8], width: usize) -> Option<Vec<u8>> {
    let seq = der::parse_one(der_sig, "signature").ok()?;
    if !seq.is(der::SEQUENCE) {
        return None;
    }
    let mut r = seq.reader();
    let mut out = Vec::with_capacity(width * 2);
    for _ in 0..2 {
        let int = r.read("signature").ok()?;
        if !int.is(der::INTEGER) {
            return None;
        }
        let v = der::strip_leading_zeros(int.value);
        if v.len() > width {
            return None;
        }
        out.extend(std::iter::repeat_n(0, width - v.len()));
        out.extend_from_slice(v);
    }
    r.is_empty().then_some(out)
}

/// Splits concatenated DER certificates.
pub(crate) fn split_concatenated(data: &[u8]) -> Result<Vec<&[u8]>> {
    let mut r = Reader::new(data);
    let mut out = Vec::new();
    while !r.is_empty() {
        out.push(r.read("certificate")?.raw);
    }
    Ok(out)
}

/// A trust anchor: a pinned root certificate.
#[derive(Debug, Clone)]
pub(crate) struct Root {
    pub name: String,
    pub der: Vec<u8>,
}

/// Verifies `chain` (leaf first) up to one of `roots` and returns the name of that root.
///
/// The chain may end with a copy of the root (matched by public key, so a re-issued root
/// certificate with the same key is the same anchor, as Google's re-issues of its RSA root are)
/// or with a certificate the root signed. Every certificate's validity is checked at `now`
/// except the leaf's when `check_leaf_validity` is false, and except a copy of the root, whose
/// pinned certificate's validity counts instead. With `check_validity` false, no dates are
/// checked at all.
pub(crate) fn verify_chain(
    chain: &[Cert<'_>],
    roots: &[Root],
    now: i64,
    check_leaf_validity: bool,
    check_validity: bool,
) -> Result<String> {
    let Some(last) = chain.last() else {
        return Err(Error::malformed("empty certificate chain"));
    };
    for (i, pair) in chain.windows(2).enumerate() {
        // Every certificate above the leaf's issuer must be allowed to sign certificates. The
        // leaf's own issuer is exempt: Google's factory-provisioned batch certificates (a Pixel 2's,
        // for one) say `cA: false` and signing only, yet sign every attestation. An attested key
        // used as an issuer is refused separately, by its key description.
        if i > 0 && !pair[1].may_sign_certificates() {
            return Err(Error::new(
                ErrorCode::UntrustedChain,
                "a certificate in the chain that may not sign certificates signed one",
            ));
        }
        pair[0].verify_signed_by(&pair[1].key)?;
    }
    let mut anchor = None;
    for root in roots {
        let cert = Cert::parse(&root.der)?;
        if cert.key.spki == last.key.spki {
            anchor = Some((root, cert, true));
            break;
        }
        if last.verify_signed_by(&cert.key).is_ok() {
            anchor = Some((root, cert, false));
            break;
        }
    }
    let Some((root, root_cert, last_is_root)) = anchor else {
        return Err(Error::new(
            ErrorCode::UntrustedChain,
            "the certificate chain doesn't end at a trusted root",
        ));
    };
    if !check_validity {
        return Ok(root.name.clone());
    }
    // The pinned certificate, or the chain's own copy of the same key, must be valid: an old
    // chain ends with an older issue of the root than the one pinned.
    if !(root_cert.valid_at(now) || (last_is_root && last.valid_at(now))) {
        return Err(Error::new(
            ErrorCode::Expired,
            format!("root {} isn't valid at the given time", root.name),
        ));
    }
    let end = if last_is_root {
        chain.len() - 1
    } else {
        chain.len()
    };
    let start = usize::from(!check_leaf_validity);
    for (i, cert) in chain.iter().enumerate().take(end).skip(start) {
        if !cert.valid_at(now) {
            return Err(Error::new(
                ErrorCode::Expired,
                format!("certificate {i} in the chain isn't valid at the given time"),
            ));
        }
    }
    Ok(root.name.clone())
}

/// Decodes the first `CERTIFICATE` block of a PEM file, or accepts DER as is.
pub(crate) fn pem_or_der(text: &str) -> Option<Vec<u8>> {
    let trimmed = text.trim();
    if let Some(start) = trimmed.find("-----BEGIN CERTIFICATE-----") {
        let body = &trimmed[start + "-----BEGIN CERTIFICATE-----".len()..];
        let end = body.find("-----END CERTIFICATE-----")?;
        let b64: String = body[..end].chars().filter(|c| !c.is_whitespace()).collect();
        crate::wire::b64decode(&b64).ok()
    } else {
        crate::wire::b64decode(trimmed).ok()
    }
}
