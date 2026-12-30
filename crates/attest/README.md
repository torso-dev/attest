# torso-attest

The verifier behind Torso Attest. It checks App Attest attestations from iOS, Android Key
Attestation chains, and the per-request assertions signed with the attested key. It is pure Rust,
makes no network calls and keeps no state. The time, the challenge, the roots (pinned by default)
and Google's revocation list are all inputs.

```rust
use torso_attest::{Attestation, Verifier, verify_assertion};

let verifier = Verifier::from_json(r#"{
  "android": { "packageName": "com.example.app", "signingCertDigests": ["AB:CD:..."] }
}"#)?;
let key = verifier.verify_attestation(&attestation, &challenge, now_unix_seconds)?;
// Store `key`. Then, for each request:
let result = verify_assertion(&key, &assertion, &client_data)?;
// Store result.counter as key.counter.
```

[docs/attest/protocol.md](../../docs/attest/protocol.md) has the wire format, and
[docs/attest/platforms.md](../../docs/attest/platforms.md) what is checked on each platform.
[`torso-attest-ffi`](../attest-ffi) builds the verifier to WebAssembly for `@torso/attest/server`.

`tests/apple.rs` and `tests/android.rs` fail every check on purpose, using synthetic chains under
test roots. `tests/real_devices.rs` verifies attestations from real devices against the pinned
roots. [tests/fixtures/README.md](tests/fixtures/README.md) lists where they come from.
