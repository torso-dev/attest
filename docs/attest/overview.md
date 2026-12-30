# Overview

Torso Attest lets a server check that a request comes from a genuine copy of your app, running on
real hardware, and that two requests come from the same install. Each install makes a P-256 key
inside the phone's secure hardware, and the platform vouches for it once: App Attest on iOS,
Android Key Attestation on Android. After that, the device signs its requests with the key, and
the server checks each signature against the key it stored.

## How it works

```text
device                                              server
  │  GET challenge  ───────────────────────────────▶  createChallenge(): 32 random bytes, stored
  │                 ◀───────────────────────────────  { challenge }
  │  getAttestedKey(challenge)
  │    iOS: DCAppAttestService.attestKey
  │    Android: AndroidKeyStore + setAttestationChallenge
  │  POST attestation ─────────────────────────────▶  verifyAttestation(): once per install
  │                                                   store { keyId, publicKey, platform,
  │                                                           verdict, counter: 0 }
  │  sign(keyId, requestData(method, path, body))
  │  request + assertion ──────────────────────────▶  verifyAssertion(): signature, counter
  │                                                   store the new counter
```

1. The server issues a random challenge, keeps it for a few minutes and accepts it once.
2. The device makes a hardware key and has the platform attest it over the challenge. The server
   verifies the attestation once and stores the device's key ID, public key, platform and verdict.
3. Every later request carries a counter and a signature by that key over the request's method,
   path and body. The server checks it against the stored key. That is one ECDSA verification,
   with no certificate chain.

[Protocol and wire format](protocol.md) has the wire format. [Platforms](platforms.md) has what
each platform's attestation proves, and how the Android policies treat GrapheneOS and other
operating systems.

## What's verified

| Check                    | iOS (App Attest)                            | Android (Key Attestation)                                            |
| ------------------------ | ------------------------------------------- | -------------------------------------------------------------------- |
| Chain of trust           | Apple App Attestation Root CA (pinned)      | Google's hardware attestation roots, RSA and the 2025 ECDSA (pinned) |
| Fresh                    | Nonce over the challenge in the certificate | `attestationChallenge` in the key description                        |
| Your app                 | RP ID hash of `<Team ID>.<bundle ID>`       | Package name and every signing certificate digest                    |
| Hardware key             | Always (Secure Enclave)                     | TEE or StrongBox, never a software key                               |
| Key generated in place   | Always                                      | `origin` is generated, P-256                                         |
| Environment / boot state | Production, or development when allowed     | Boot state, lock state and patch levels, by [policy](platforms.md)   |
| Revocation               | n/a                                         | Google's status list, when you pass it in                            |
| Replay of requests       | App Attest's counter, strictly increasing   | A counter the device keeps per key, strictly increasing              |

The web has no hardware attestation, so the client there reports `unsupported`. So do iOS
simulators, devices without App Attest and Android devices without a hardware keystore. The app
sends those requests unattested, and the server decides what an unattested request may do.

## Packages

| Where                  | What                                                                                        |
| ---------------------- | ------------------------------------------------------------------------------------------- |
| `@torso/attest`        | The device client: a React Native Turbo Module (Swift and Kotlin), `unsupported` on the web |
| `@torso/attest/server` | The verifier for Node.js, Cloudflare Workers and bundlers that copy `.wasm` files           |
| `torso-attest` (Rust)  | The verifier itself. `torso-attest-ffi` builds it to WebAssembly for the package            |

The verifier makes no network calls and keeps no state. The time, the challenge, the roots and
Google's revocation list are all inputs, so it behaves the same in a test as on a server.

## On the device

```ts
import { getAttestedKey, requestData, sign, storedKeyId } from "@torso/attest";

let keyId = await storedKeyId();
if (keyId === null) {
  const { challenge } = await api.get("/attest/challenge");
  const attestation = await getAttestedKey(challenge);
  if ("unsupported" in attestation) {
    // A simulator, an old device or the web: carry on unattested.
  } else {
    await api.post("/attest/register", { challenge, attestation });
    keyId = attestation.keyId;
  }
}

const body = JSON.stringify(report);
const headers: Record<string, string> = {};
if (keyId !== null) {
  const assertion = await sign(keyId, requestData("POST", "/v1/reports", body));
  headers["Torso-Attest"] = JSON.stringify(assertion);
}
await fetch(`${base}/v1/reports`, { method: "POST", body, headers });
```

When the key has gone, `sign` rejects with an `AttestKeyError` whose `code` is `key_invalid`.
This happens when the app's data is restored onto a new install or device. Register again.

Each scope has its own key. Pass `{ scope: "payments" }` to use one other than `"default"`. This is
for apps that register with more than one server: an App Attest key can only be attested once, so
two servers can't share one.

## On the server

```ts
import { AttestVerifier, createChallenge, requestData } from "@torso/attest/server";

const verifier = new AttestVerifier({
  ios: { teamId: "ABCDE12345", bundleId: "com.example.app" },
  android: {
    packageName: "com.example.app",
    signingCertDigests: ["AB:CD:..."], // Play App Signing's key, as Play Console shows it
  },
});

// GET /attest/challenge
const { challenge, bytes } = createChallenge();
await challenges.put(challenge, { expiresAt: Date.now() + 5 * 60_000 });

// POST /attest/register
const issued = await challenges.take(body.challenge); // once only
const key = verifier.verifyAttestation(body.attestation, issued.bytes);
await devices.put(key.keyId, key);

// Any attested request
const assertion = JSON.parse(request.headers["torso-attest"]);
const stored = await devices.get(assertion.keyId);
const { counter } = verifier.verifyAssertion(
  stored,
  assertion,
  requestData("POST", "/v1/reports", rawBody),
);
await devices.update(stored.keyId, { counter });
```

A refusal throws an `AttestationError` with a stable `code`, such as `challenge_mismatch` or
`counter_replay`. [Error codes](protocol.md#error-codes) lists them.

## What it doesn't do

It isn't Play Integrity or DeviceCheck. No Google or Apple service is called, at attestation or
later. The verifier returns Apple's receipt (`receipt`) for servers that want App Attest's
fraud metric.

It proves the app and the hardware, not the person. Someone with a genuine phone and your genuine
app can still script it. Attestation makes that cost a phone per identity, and the per-install key
and counter make each one countable.
