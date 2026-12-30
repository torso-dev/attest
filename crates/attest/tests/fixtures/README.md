# Real-device attestations

Captured from real devices by others and published with their test suites; kept here as published. Their licences are in [LICENSES](LICENSES).

| Files | Source | Licence |
| ----- | ------ | ------- |
| `android/*.pem`, `android/*.json` | [android/keyattestation](https://github.com/android/keyattestation) `testdata/` (Google's Kotlin key attestation library): chains and their decoded key descriptions | [Apache-2.0](LICENSES/Apache-2.0.txt) |
| `android/google-status-sample.json` | [google/android-key-attestation](https://github.com/google/android-key-attestation) `src/test/resources/status.json` | [Apache-2.0](LICENSES/Apache-2.0.txt) |
| `apple/ios14_3_development.json` | [iansampson/AppAttest](https://github.com/iansampson/AppAttest) `Tests/AppAttestTests/TestData.swift` (`iOS14_3` attestation and assertion) | [MIT](LICENSES/MIT-AppAttest.txt), © 2020–2022 Ian Sampson |
| `apple/chiff_production.json` | [bas-d/appattest](https://github.com/bas-d/appattest) `attestation/attestation_test.go`, `assertion/assertion_test.go` | [BSD-3-Clause](LICENSES/BSD-3-Clause-appattest.txt), © 2019 Duo Labs |

The Apple files were reshaped into JSON (same base64 values). Each `.json` beside an Android
chain is that library's decoding of it; the tests read the challenge, package, signer digests and
creation time from it.
