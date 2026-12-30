# Contributing

Issues and pull requests are welcome.

Each release arrives here as a single commit, so a pull request is reviewed as usual but not merged
directly: once it's accepted, we add it to the next release and close the pull request with a
comment. "Closed" doesn't mean rejected.

To report a security problem, such as a way past the verifier, don't open an issue: use
[private vulnerability reporting](https://github.com/torso-dev/attest/security/advisories/new).

## Layout

| Path                           | What                                                               |
| ------------------------------ | ------------------------------------------------------------------ |
| `crates/attest`                | The verifier, in Rust                                              |
| `crates/attest/roots`          | Apple's and Google's attestation root certificates                 |
| `crates/attest/tests/fixtures` | Attestations from real devices, published by others: see README.md |
| `crates/attest-ffi`            | What the Rust exposes to JavaScript                                |
| `packages/attest`              | The npm package: the device module (Swift, Kotlin) and the server  |
| `docs`                         | The guides and the protocol                                        |

## Checking a change

You need Rust, Node.js 24 or later, pnpm, and `wasm-bindgen` 0.2.130
(`cargo install wasm-bindgen-cli@0.2.130 --locked`).

```sh
cargo test                            # the Rust
pnpm install
pnpm build                            # the WebAssembly, the bindings and the npm package
pnpm --filter @torso/attest test
pnpm --filter @torso/attest typecheck
pnpm --filter @torso/attest lint
pnpm --filter @torso/attest fmt
cargo fmt && cargo clippy --all-targets
```

The device side has no automated test on a phone: App Attest and Key Attestation need real
hardware. If you change the Swift or Kotlin, say in the pull request which devices you tried.

By contributing, you agree to license your work under the [MIT licence](LICENSE).
