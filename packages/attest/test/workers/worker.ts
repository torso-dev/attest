// Resolved through `package.json`'s `exports`, as it is for users.
import {
  AttestationError,
  AttestVerifier,
  createChallenge,
  fromBase64url,
} from "@torso/attest/server";

import f from "../../../../crates/attest/tests/fixtures/apple/ios14_3_development.json";

const code = (run: () => unknown): string => {
  try {
    run();
    return "no error";
  } catch (e) {
    return e instanceof AttestationError ? e.code : `not ours: ${String(e)}`;
  }
};

export default {
  fetch: () => {
    const verifier = new AttestVerifier({
      ios: { teamId: f.teamId, bundleId: f.bundleId, allowDevelopment: true },
    });
    const key = verifier.verifyAttestation(
      { v: 1, platform: "ios", keyId: f.keyId, attestation: f.attestation },
      f.challenge,
      { now: f.attestedAt * 1000 },
    );
    const assertion = { v: 1 as const, keyId: key.keyId, assertion: f.assertion.assertion };
    return Response.json({
      securityLevel: key.verdict.securityLevel,
      counter: verifier.verifyAssertion(key, assertion, fromBase64url(f.assertion.clientData))
        .counter,
      tampered: code(() => verifier.verifyAssertion(key, assertion, "tampered")),
      challenge: createChallenge().bytes.length,
    });
  },
};
