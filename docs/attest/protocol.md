# Protocol and wire format

Everything on the wire is JSON. Bytes are base64url without padding (RFC 4648 §5). The verifier
also accepts padded and standard base64. Every message carries `"v": 1`, and the verifier refuses
versions it doesn't know with `unsupported`.

## 1. Challenge

The server makes 16 to 64 random bytes, stores them for a few minutes and sends them as base64url.
32 bytes is a good size. The Android client accepts at most 128. Accept each challenge once: delete
it when a registration uses it, whether or not verification succeeds.

```json
{ "challenge": "q83vASNFZ4mrze8BI0VniavN7wEjRWeJq83vASNFZ4k" }
```

`createChallenge()` in `@torso/attest/server` makes one of 32 bytes. Storing and expiring it is
up to the server.

## 2. Attestation (registration)

The device makes a P-256 key in secure hardware and has the platform attest it over the
challenge, then sends:

```json
{
  "challenge": "q83vASNFZ4mrze8BI0VniavN7wEjRWeJq83vASNFZ4k",
  "attestation": {
    "v": 1,
    "platform": "android",
    "keyId": "2o0syRGn1HDKDv85d522XBC9nLqrHWHGnt_mJ5hWMQM",
    "attestation": "MIIC..."
  }
}
```

The outer object is only a suggestion. The server needs to know which challenge it issued, and
echoing it back is the simplest way. The inner object is the `Attestation` that `getAttestedKey`
returns and `verifyAttestation` takes.

| Field         | Meaning                                                                                                              |
| ------------- | -------------------------------------------------------------------------------------------------------------------- |
| `v`           | 1                                                                                                                    |
| `platform`    | `ios` or `android`                                                                                                   |
| `keyId`       | SHA-256 of the key's uncompressed public point (`04 ‖ x ‖ y`), base64url. App Attest's key ID                        |
| `attestation` | iOS: App Attest's CBOR attestation object. Android: the Keystore chain, leaf first, as concatenated DER certificates |

On iOS, the client passes `clientDataHash = SHA-256(challenge)` to `attestKey`. Apple's
certificate carries `nonce = SHA-256(authData ‖ clientDataHash)` in extension
1.2.840.113635.100.8.2.

On Android, the client passes the raw challenge bytes to `setAttestationChallenge`. They come back
as `attestationChallenge` in the key description extension (1.3.6.1.4.1.11129.2.1.17).

On success the verifier returns a registered key, which the server stores against the device:

```json
{
  "v": 1,
  "keyId": "2o0syRGn1HDKDv85d522XBC9nLqrHWHGnt_mJ5hWMQM",
  "platform": "android",
  "publicKey": "BLqK-9_4UD0ZwmKwKtnRtFQjVrmTPv8Upbby6NIFm1X_jm7mnsOI_OTgfugeMAs3EhSb0ErTVjLUZGxXn5pADQs",
  "counter": 0,
  "appId": "com.example.app",
  "verdict": {
    "securityLevel": "strongbox",
    "root": "google-key-attestation-ca1",
    "level": "locked",
    "bootState": "self_signed",
    "deviceLocked": true,
    "verifiedBootKey": "cd7479653aa88208f9f03034810ef9b7b0af8a9d41e2000e458ac403a2acb233",
    "knownOs": "GrapheneOS (Pixel 8)",
    "osVersion": 160000,
    "osPatchLevel": 202611,
    "vendorPatchLevel": 20261105,
    "bootPatchLevel": 20261105,
    "attestationVersion": 400,
    "keyMintVersion": 400
  }
}
```

| `verdict` field      | Platform | Meaning                                                                                      |
| -------------------- | -------- | -------------------------------------------------------------------------------------------- |
| `securityLevel`      | both     | `secure_enclave`, `tee` or `strongbox`                                                       |
| `root`               | both     | Which pinned root the chain ended at (`custom-…` for configured ones)                        |
| `environment`        | iOS      | `production` or `development`                                                                |
| `level`              | Android  | The strongest [policy](platforms.md#policies) met: `stock`, `locked` or `hardware`           |
| `bootState`          | Android  | `verified`, `self_signed`, `unverified` or `failed`                                          |
| `deviceLocked`       | Android  | Whether the bootloader is locked                                                             |
| `verifiedBootKey`    | Android  | Hex digest of the key that signed the OS                                                     |
| `knownOs`            | Android  | The allowlisted OS that key belongs to, if any                                               |
| `os…`, `…PatchLevel` | Android  | As the secure hardware reports them: YYYYMM for the OS, usually YYYYMMDD for vendor and boot |

iOS keys also carry `receipt`, Apple's receipt, for servers that use App Attest's fraud metric.

## 3. Assertions (each request)

The device signs client data. For HTTP that is the UTF-8 bytes of `"<METHOD> <path>\n"` followed
by the raw body, which `requestData(method, path, body)` builds. The method is upper-cased. Other
uses may sign other bytes, as long as both sides build the same ones. Include anything that must
not be replayed into another request, such as the path, a timestamp or the body.

```json
{
  "v": 1,
  "keyId": "2o0syRGn1HDKDv85d522XBC9nLqrHWHGnt_mJ5hWMQM",
  "assertion": "omlzaWduYXR1cmVY..."
}
```

How it travels is up to you. The examples in these docs send it as JSON in a `Torso-Attest`
request header.

| Platform | `assertion` bytes                                           | Signed message                                                                                      | Counter                                                      |
| -------- | ----------------------------------------------------------- | --------------------------------------------------------------------------------------------------- | ------------------------------------------------------------ |
| iOS      | App Attest's CBOR `{ signature, authenticatorData }`        | ES256 over `SHA-256(authenticatorData ‖ SHA-256(clientData))`                                       | In `authenticatorData` (4 bytes), kept by the Secure Enclave |
| Android  | Counter (8 bytes, big-endian), then the DER ECDSA signature | ES256 (`SHA256withECDSA`) over `"torso-attest/android-assertion/1" ‖ counter ‖ SHA-256(clientData)` | Kept by the app per key, written before each signature       |

The 32-byte ASCII prefix on Android separates these signatures from anything else the key could
sign.

The verifier checks, in order, that the key ID is the registered one (`wrong_key`), the signature
(`bad_signature`), on iOS that the RP ID hash is the registered app's (`wrong_app`), and that the
counter is greater than the stored one (`counter_replay`). It returns `{ "counter": n }`. Store
`n` as the key's `counter`.

Counters may skip numbers, for example after a request that never arrived, but never go back. So a
device should send its requests one at a time per key. If a request loses a race with a later one,
retry it with a fresh assertion.

## Error codes

Refusals carry one of these codes (Rust `ErrorCode`, TypeScript `AttestationError.code`):

| Code                      | Meaning                                                                           |
| ------------------------- | --------------------------------------------------------------------------------- |
| `malformed`               | Doesn't parse: base64url, JSON, CBOR, DER, certificate structure                  |
| `unsupported`             | An unknown wire version or attestation format                                     |
| `platform_not_configured` | The verifier has no `ios` or `android` section for this platform                  |
| `invalid_config`          | The configuration is wrong (a bad root, digest or boot key)                       |
| `untrusted_chain`         | A signature in the chain fails, it doesn't end at a pinned root, or a forged leaf |
| `expired`                 | A certificate isn't valid at the given time                                       |
| `revoked`                 | A certificate is on Google's revocation list                                      |
| `challenge_mismatch`      | The attestation is over a different challenge                                     |
| `key_id_mismatch`         | `keyId` isn't the attested key's                                                  |
| `wrong_app`               | Another app: App ID (iOS) or package name (Android)                               |
| `wrong_signer`            | The app is signed with a certificate that isn't in `signingCertDigests`           |
| `software_key`            | The key or its attestation is in software                                         |
| `key_not_generated`       | The key was imported, or isn't EC P-256                                           |
| `development_environment` | An App Attest development key, and `allowDevelopment` is off                      |
| `boot_state`              | The boot or lock state doesn't meet the Android policy                            |
| `patch_level`             | The OS patch level is older than `minOsPatchLevel`, or isn't reported             |
| `bad_signature`           | An assertion's signature doesn't verify                                           |
| `counter_replay`          | An assertion's counter isn't greater than the last one accepted                   |
| `wrong_key`               | An assertion names a different key from the registered one                        |

## Verifier configuration

```json
{
  "ios": { "teamId": "ABCDE12345", "bundleId": "com.example.app", "allowDevelopment": false },
  "android": {
    "packageName": "com.example.app",
    "signingCertDigests": ["AB:CD:EF:…"],
    "policy": "hardware",
    "bootKeys": [{ "key": "…hex…", "name": "Our own OS" }],
    "knownOsBootKeys": true,
    "minOsPatchLevel": 202401,
    "allowExpiredChain": false,
    "revocations": { "entries": { "…serial…": { "status": "REVOKED" } } }
  },
  "roots": { "apple": ["-----BEGIN CERTIFICATE-----…"], "android": ["…"] }
}
```

You only need the sections for the platforms you ship. `roots` replaces a platform's pinned roots.
It's for tests and emergency root rotations, not normal use. `revocations` is Google's list from
`https://android.googleapis.com/attestation/status`, exactly as fetched. Fetch it at most daily,
cache it, and build a new verifier when it changes.
