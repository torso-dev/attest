// The WebAssembly verifier against attestations captured from real devices (the Rust crate's
// fixtures: crates/attest/tests/fixtures). The Rust tests cover every rejection path with
// synthetic chains; these prove the same verifier answers through the bindings.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";

import { describe, expect, it } from "vitest";

import {
  AttestationError,
  AttestVerifier,
  createChallenge,
  fromBase64url,
  knownOsBootKeys,
  requestData,
  verifyAssertion,
  type Attestation,
} from "../src/server";

const fixtures = resolve(import.meta.dirname, "../../../crates/attest/tests/fixtures");
const json = (path: string) => JSON.parse(readFileSync(join(fixtures, path), "utf8"));

/** The code `body` is refused with; throws if it isn't refused with an `AttestationError`. */
function refusal(body: () => unknown): string {
  let error: unknown;
  try {
    body();
  } catch (e) {
    error = e;
  }
  if (!(error instanceof AttestationError)) {
    throw new Error(`expected an AttestationError, got ${String(error)}`);
  }
  return error.code;
}

describe("App Attest", () => {
  const f = json("apple/ios14_3_development.json");
  const attestation: Attestation = {
    v: 1,
    platform: "ios",
    keyId: f.keyId,
    attestation: f.attestation,
  };
  const now = f.attestedAt * 1000;

  it("verifies a real device's attestation and assertion", () => {
    const verifier = new AttestVerifier({
      ios: { teamId: f.teamId, bundleId: f.bundleId, allowDevelopment: true },
    });
    const key = verifier.verifyAttestation(attestation, f.challenge, { now });
    expect(key.platform).toBe("ios");
    expect(key.verdict).toMatchObject({
      securityLevel: "secure_enclave",
      environment: "development",
      root: "apple-app-attestation-root-ca",
    });
    expect(key.counter).toBe(0);

    const assertion = { v: 1 as const, keyId: key.keyId, assertion: f.assertion.assertion };
    const clientData = fromBase64url(f.assertion.clientData);
    expect(verifier.verifyAssertion(key, assertion, clientData)).toEqual({ counter: 1 });
    expect(refusal(() => verifyAssertion({ ...key, counter: 1 }, assertion, clientData))).toBe(
      "counter_replay",
    );
    expect(refusal(() => verifyAssertion(key, assertion, "tampered"))).toBe("bad_signature");
  });

  it("refuses development keys by default, and other challenges", () => {
    const verifier = new AttestVerifier({ ios: { teamId: f.teamId, bundleId: f.bundleId } });
    expect(refusal(() => verifier.verifyAttestation(attestation, f.challenge, { now }))).toBe(
      "development_environment",
    );
    const dev = new AttestVerifier({
      ios: { teamId: f.teamId, bundleId: f.bundleId, allowDevelopment: true },
    });
    expect(refusal(() => dev.verifyAttestation(attestation, new Uint8Array([1, 2]), { now }))).toBe(
      "challenge_mismatch",
    );
    expect(refusal(() => dev.verifyAttestation(attestation, f.challenge))).toBe("expired");
  });
});

describe("Android Key Attestation", () => {
  const pem = readFileSync(join(fixtures, "android/caiman_sdk36_TEE_EC_RKP.pem"), "utf8");
  const meta = json("android/caiman_sdk36_TEE_EC_RKP.json");
  const chain = [...pem.matchAll(/-----BEGIN CERTIFICATE-----([\s\S]*?)-----END/g)].map((m) =>
    Buffer.from(m[1]!.replace(/\s/g, ""), "base64"),
  );
  const leaf = chain[0]!;
  const marker = Buffer.from("06082a8648ce3d030107034200", "hex");
  const at = leaf.indexOf(marker) + marker.length;
  const point = leaf.subarray(at, at + 65);
  const keyId = createHash("sha256").update(point).digest("base64url");
  const attestation: Attestation = {
    v: 1,
    platform: "android",
    keyId,
    attestation: Buffer.concat(chain).toString("base64url"),
  };
  const app = meta.softwareEnforced.attestationApplicationId;
  const config = {
    android: { packageName: app.packages[0].name, signingCertDigests: app.signatures },
  };
  const now = Number(meta.softwareEnforced.creationDateTime);
  const challenge = Buffer.from(meta.attestationChallenge, "base64");

  it("verifies a Pixel 9 Pro's TEE attestation", () => {
    const key = new AttestVerifier(config).verifyAttestation(attestation, challenge, { now });
    expect(key.platform).toBe("android");
    expect(key.verdict).toMatchObject({
      securityLevel: "tee",
      level: "stock",
      bootState: "verified",
      deviceLocked: true,
      osPatchLevel: 202511,
      root: "google-hardware-attestation-root-rsa",
    });
  });

  it("applies the configuration", () => {
    const wrongSigner = new AttestVerifier({
      android: { packageName: app.packages[0].name, signingCertDigests: ["00".repeat(32)] },
    });
    expect(refusal(() => wrongSigner.verifyAttestation(attestation, challenge, { now }))).toBe(
      "wrong_signer",
    );
    const patched = new AttestVerifier({
      android: { ...config.android, minOsPatchLevel: 202601 },
    });
    expect(refusal(() => patched.verifyAttestation(attestation, challenge, { now }))).toBe(
      "patch_level",
    );
    const revoked = new AttestVerifier({
      android: {
        ...config.android,
        revocations: { entries: { ed74866372b0791cf1478b39fad0f755593ad3: { status: "REVOKED" } } },
      },
    });
    expect(refusal(() => revoked.verifyAttestation(attestation, challenge, { now }))).toBe(
      "revoked",
    );
    expect(refusal(() => new AttestVerifier({}).verifyAttestation(attestation, challenge))).toBe(
      "platform_not_configured",
    );
  });

  it("refuses bad configuration", () => {
    expect(
      refusal(
        () => new AttestVerifier({ android: { packageName: "a", signingCertDigests: ["nope"] } }),
      ),
    ).toBe("invalid_config");
  });
});

describe("helpers", () => {
  it("makes random challenges", () => {
    const a = createChallenge();
    const b = createChallenge(16);
    expect(a.bytes).toHaveLength(32);
    expect(b.bytes).toHaveLength(16);
    expect(fromBase64url(a.challenge)).toEqual(a.bytes);
    expect(a.challenge).not.toBe(createChallenge().challenge);
  });

  it("lists the built-in boot keys", () => {
    const keys = knownOsBootKeys();
    expect(keys.length).toBeGreaterThanOrEqual(21);
    expect(keys).toContainEqual({
      key: "cd7479653aa88208f9f03034810ef9b7b0af8a9d41e2000e458ac403a2acb233",
      name: "GrapheneOS (Pixel 8)",
    });
  });

  it("exports requestData", () => {
    expect(requestData("get", "/a")).toEqual(new Uint8Array(Buffer.from("GET /a\n")));
  });
});
