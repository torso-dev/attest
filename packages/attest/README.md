# Torso Attest

Check on your server that a request comes from a genuine copy of your app on a real phone, using
App Attest on iOS and Android Key Attestation on Android. MIT licensed.

Each install makes a P-256 key in the phone's secure hardware, and the platform attests it once.
After that the app signs its requests with the key. The server verifies the attestation once, then
checks each request's signature against the key it stored.

- The device side is a React Native Turbo Module in Swift and Kotlin. On the web every call reports
  `unsupported`.
- The server side, `@torso/attest/server`, is a verifier written in Rust and compiled to
  WebAssembly. It makes no network calls and keeps no state.
- No Google or Apple service is called, so it works on phones without Google Play services and on
  GrapheneOS.

## Install

```sh
npm install @torso/attest
```

On React Native, rebuild the app after installing: the Turbo Module autolinks. You need the New
Architecture, and Android 10 (API 29) or iOS 15.1 or later. On iOS, add the App Attest capability
to the app. Android needs no setup.

The verifier runs in Node.js, in Cloudflare Workers with no extra setup, and in bundlers that copy
`.wasm` files.

## Use

On the device:

```ts
import { getAttestedKey, requestData, sign } from "@torso/attest";

const attestation = await getAttestedKey(challenge); // from your server
if ("unsupported" in attestation) {
  // A simulator, an old device or the web: send requests unattested.
} else {
  await api.post("/attest/register", { challenge, attestation });
  const assertion = await sign(attestation.keyId, requestData("POST", "/v1/reports", body));
}
```

| Function                           | Does                                                                                                       |
| ---------------------------------- | ---------------------------------------------------------------------------------------------------------- |
| `isSupported()`                    | `{ supported: true }` or `{ supported: false, reason }`                                                    |
| `getAttestedKey(challenge, o?)`    | Makes the scope's key (replacing the old one) and attests it: the wire `Attestation`, or `{ unsupported }` |
| `sign(keyId, data, o?)`            | The wire `Assertion` over `data` (bytes, or a string as UTF-8)                                             |
| `storedKeyId(o?)`                  | The scope's key ID, or `null`                                                                              |
| `deleteKey(o?)`                    | Forgets the scope's key                                                                                    |
| `requestData(method, path, body?)` | The client data an HTTP request signs                                                                      |

`o` is `{ scope }`, default `"default"`. Each scope has its own key. Other failures throw an
`AttestKeyError` whose `code` is `key_invalid` (register again), `no_key` or `failed`.

On the server:

```ts
import { AttestVerifier, createChallenge, requestData } from "@torso/attest/server";

const verifier = new AttestVerifier({
  ios: { teamId: "ABCDE12345", bundleId: "com.example.app" },
  android: { packageName: "com.example.app", signingCertDigests: ["AB:CD:…"] },
});
const key = verifier.verifyAttestation(attestation, storedChallengeBytes); // store `key`
const { counter } = verifier.verifyAssertion(key, assertion, requestData(method, path, rawBody));
// store `counter` as key.counter
```

A refusal throws an `AttestationError` with a stable `code`. `knownOsBootKeys()` lists the
GrapheneOS keys the verifier trusts by default.

The verifier is also a Rust crate,
[`torso-attest`](https://github.com/torso-dev/attest/tree/main/crates/attest).

## Guides

- [Overview](https://github.com/torso-dev/attest/blob/main/docs/attest/overview.md)
- [Protocol and wire format](https://github.com/torso-dev/attest/blob/main/docs/attest/protocol.md)
- [Platforms, GrapheneOS and policies](https://github.com/torso-dev/attest/blob/main/docs/attest/platforms.md)

## Building

`pnpm --filter @torso/attest bindings` builds the verifier's WebAssembly and regenerates
`src/generated/wasm`. The generated TypeScript is committed and the `.wasm` isn't. It needs
`wasm-bindgen` 0.2.130. `pnpm --filter @torso/attest test` runs the client tests, and runs the
verifier against attestations from real devices in `crates/attest/tests/fixtures`.

## Licence

[MIT](https://github.com/torso-dev/attest/blob/main/LICENSE).
