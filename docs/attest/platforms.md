# Platforms, GrapheneOS and policies

## iOS: App Attest

The client uses `DCAppAttestService`: `generateKey`, then `attestKey` with
`clientDataHash = SHA-256(challenge)`, and `generateAssertion` for each request. The key lives in
the Secure Enclave and never leaves it.

### Set-up

Add the App Attest capability to the app (the
`com.apple.developer.devicecheck.appattest-environment` entitlement). Debug builds use the
`development` environment, and the verifier refuses their keys unless `allowDevelopment` is on.
App Store, TestFlight and Ad Hoc builds use `production`. Give the verifier your Team ID and
bundle ID.

### Unsupported devices

Simulators report `{ unsupported: "simulator" }`. Devices where `DCAppAttestService.isSupported`
is false report `not_supported`, which includes some App Clips and older hardware.

### Keys

The key ID for each scope is kept in `UserDefaults`. App Attest keys don't survive a reinstall. A
backup restored onto a new install or device carries an ID whose key isn't there, so `sign`
rejects with `key_invalid` and forgets the ID, and the app registers again. App Attest can't
delete a key, so `deleteKey` only forgets its ID.

### What the verifier checks

These are the steps of Apple's "Validating apps that connect to your server", in order:

1. The `x5c` chain (credential certificate, Apple's intermediate) verifies to the pinned Apple App
   Attestation Root CA, and every certificate is valid at the given time.
2. `nonce = SHA-256(authData ‖ SHA-256(challenge))` equals the nonce in the credential
   certificate's extension 1.2.840.113635.100.8.2.
3. The key ID is SHA-256 of the credential certificate's public key.
4. `authData`'s RP ID hash is SHA-256 of `<Team ID>.<bundle ID>`.
5. The counter is 0.
6. The AAGUID is `appattest` (production) or `appattestdevelop` (development, if allowed).
7. The credential ID is the key ID.

## Android: Key Attestation

The client generates an EC P-256 signing key in the `AndroidKeyStore` with
`setAttestationChallenge`, in StrongBox when the device has it (falling back to the TEE), and sends
the key's certificate chain. This is Android's own key attestation, not Play Integrity. No Google
service is involved, so it works on devices without Google Play services and on alternative
operating systems.

### Unsupported devices

A device that reports no hardware keystore, or whose new key comes out software-backed (emulators,
devices with a broken TEE), reports `{ unsupported: "no_hardware_keystore" }`. Sending an
attestation would be pointless, since every verifier refuses software keys.

### Keys and counters

The key for each scope is under the alias `dev.torso.attest.<scope>` and goes when the app is
uninstalled. Assertion counters are kept in `SharedPreferences` under the key's ID. Each is written
before the signature that uses it, so a counter is never used twice. A backup restored onto a new
install meets a new key, so its counter starts again at 1.

### Signing certificate digests

Give the verifier the SHA-256 digests of the certificates the app is signed with. With Play App
Signing, that is Play's app signing key (Play Console → App integrity → App signing), not your
upload key. For builds you sign yourself, `apksigner verify --print-certs` prints it. Hex with
colons, as those tools print, and base64 both work. Every certificate the device reports must be
listed, so add the new one before rotating a key.

The package name and signing digests come from Android's keystore service, not from the secure
hardware, so they are only as trustworthy as the OS. Where that matters, use the `locked` or
`stock` policy as well.

### What the verifier checks

1. The chain, leaf first, verifies certificate by certificate to one of the pinned Google roots,
   matched by public key: the RSA-4096 root (`serialNumber=f92009e853b6b045`, reissued in 2016,
   2019 and 2022 with the same key) and the ECDSA P-384 "Key Attestation CA1" root Google
   introduced in 2025 for remotely provisioned keys. A chain may end with a copy of the root or
   with a certificate the root signed.
2. Every certificate except the leaf is valid at the given time. Remotely provisioned (RKP)
   intermediates last days or weeks, and expiry is how Google retires them. The leaf's dates are
   placeholders the device writes, so they aren't checked.
3. If you pass Google's status list, no certificate's serial number is `REVOKED` or `SUSPENDED`.
4. Only the leaf carries a key description. Any key in the TEE can sign arbitrary bytes, so a chain
   whose second certificate is itself an attested key could end in a forged leaf.
5. The attestation and KeyMint security levels are TEE or StrongBox, not software.
6. `attestationChallenge` is the challenge.
7. `attestationApplicationId` names your package, and every signing certificate digest in it is
   in `signingCertDigests`.
8. The key was generated in hardware (`origin`), as an EC key on P-256, and its ID matches.
9. The root of trust meets the policy (below), and the OS patch level meets `minOsPatchLevel` if
   set.

### Expired factory chains

Devices that still use keys provisioned at the factory, rather than by Google's remote provisioning
(Android 12 and later), chain through batch certificates that expire. Many from 2016 expired in
May 2026, so an Xperia 10 III or a Pixel 2 attesting today fails with `expired`. Set
`allowExpiredChain` to accept them anyway. Pass the revocation list too, since expiry no longer
retires anything then. The default follows Google's advice and refuses them.

## Policies

Every attestation that passes the checks above gets a verdict `level`: the strongest of these it
meets. `policy` in the configuration is the weakest the server accepts.

| Level      | Means                                                                                                                   | Who passes                                             |
| ---------- | ----------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------ |
| `hardware` | A genuine device with a hardware-backed key, whatever it boots                                                          | Every genuine Android device, unlocked bootloaders too |
| `locked`   | Locked bootloader, and the maker's OS (`verified`) or an allowlisted one (`self_signed` with a known `verifiedBootKey`) | Stock devices, GrapheneOS on supported Pixels          |
| `stock`    | Locked bootloader running the maker's own OS (`verified`)                                                               | Stock devices only                                     |

The default is `hardware`. That still proves the request comes from your genuine app's key on a
real phone, with one key per install, which is enough to count devices and trust what they report.
An unlocked device can run anything, so use `locked` or `stock` where a modified OS is itself the
risk. Where you can, store the verdict and decide per feature rather than refusing registration.

## GrapheneOS and other operating systems

GrapheneOS, CalyxOS and other operating systems that support relocking the bootloader boot with
the bootloader locked and the OS signed by its own key. Key attestation reports that as
`self_signed`, with the OS's key in `verifiedBootKey`. That is as strong as a stock device's
`verified`, as long as you trust the key.

The verifier ships GrapheneOS's official verified boot key fingerprints, one per supported Pixel
(Pixel 6 to Pixel 10a), from GrapheneOS's
[attestation compatibility guide](https://grapheneos.org/articles/attestation-compatibility-guide),
cross-checked against their signed `attestation.json` (signature verified, timestamp 1776709772)
on 2026-12-07. With them, a GrapheneOS phone with a locked bootloader meets `locked`, and its
verdict names it (`knownOs: "GrapheneOS (Pixel 8)"`).

When GrapheneOS adds devices, add their keys to the configuration's `bootKeys` until the built-in
list catches up. The list is `GRAPHENEOS_BOOT_KEYS` in `crates/attest/src/roots.rs`. To refresh
it, take the keys from `https://grapheneos.org/attestation.json`, after checking its OpenSSH
signature against `https://grapheneos.org/allowed_signers` and that its timestamp went up.

For other operating systems, add their keys to `bootKeys` with a name. To trust only your own
list, set `knownOsBootKeys: false`.

`stock` refuses GrapheneOS. Use it only where that is what you want.

## Web

Browsers have no hardware attestation. On the web, `getAttestedKey` reports
`{ unsupported: "web" }`, `isSupported` reports false, `storedKeyId` returns `null`, `deleteKey`
does nothing and `sign` throws. Shared code can call them on every platform.
