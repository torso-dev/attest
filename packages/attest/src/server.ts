/**
 * Torso Attest's verifier, for the server: Rust compiled to WebAssembly, the same code as the
 * `torso-attest` crate. It makes no network calls and keeps no state; storing challenges and
 * registered keys is yours (docs/attest/overview.md).
 *
 *     const verifier = new AttestVerifier({ android: { packageName, signingCertDigests } });
 *     // Registration, once per device and scope:
 *     const key = verifier.verifyAttestation(body, storedChallenge);  // store `key`
 *     // Each request:
 *     const { counter } = verifier.verifyAssertion(key, assertion, requestData(method, path, body));
 *     // store `counter` as key.counter
 */
import { base64url, fromBase64url, toBytes } from "./bytes";
import * as ffi from "./ffi";
import type {
  Assertion,
  AttestErrorCode,
  Attestation,
  BootKey,
  RegisteredKey,
  VerifierConfig,
} from "./types";

export { base64url, fromBase64url, requestData } from "./bytes";
export type * from "./types";

/** A refused attestation or assertion, or a bad configuration. */
export class AttestationError extends Error {
  override readonly name = "AttestationError";
  readonly code: AttestErrorCode;

  constructor(code: AttestErrorCode, message: string) {
    super(message);
    this.code = code;
  }
}

function call<T>(body: () => T): T {
  try {
    return body();
  } catch (e) {
    if (ffi.AttestError.instanceOf(e)) {
      const { code, message } = (e as { inner: { code: string; message: string } }).inner;
      throw new AttestationError(code as AttestErrorCode, message);
    }
    throw e;
  }
}

const buffer = (bytes: Uint8Array): ArrayBuffer =>
  bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;

const challengeBytes = (challenge: Uint8Array | string): Uint8Array =>
  typeof challenge === "string" ? fromBase64url(challenge) : challenge;

/**
 * A fresh challenge: `bytes` random bytes (32 by default), and the same as base64url to send.
 * Store it, give it a short lifetime, and accept each one once.
 */
export function createChallenge(bytes = 32): { challenge: string; bytes: Uint8Array } {
  const raw = new Uint8Array(bytes);
  // WebCrypto's CSPRNG: global in Node 20+, Workers, Deno, Bun and browsers.
  (
    globalThis as unknown as { crypto: { getRandomValues(a: Uint8Array): void } }
  ).crypto.getRandomValues(raw);
  return { challenge: base64url(raw), bytes: raw };
}

/** Verifies attestations and assertions for one app configuration. Reuse it. */
export class AttestVerifier {
  readonly #inner: ffi.AttestVerifier;

  constructor(config: VerifierConfig) {
    this.#inner = call(() => new ffi.AttestVerifier(JSON.stringify(config)));
  }

  /**
   * Verifies a device's attestation over the challenge you issued (raw bytes, or the base64url you
   * sent). Throws an {@link AttestationError} if refused; otherwise store the result against the
   * device.
   */
  verifyAttestation(
    attestation: Attestation,
    challenge: Uint8Array | string,
    options: { now?: Date | number } = {},
  ): RegisteredKey {
    const now = options.now ?? Date.now();
    const seconds = Math.floor((now instanceof Date ? now.getTime() : now) / 1000);
    const json = call(() =>
      this.#inner.verifyAttestation(
        JSON.stringify(attestation),
        buffer(challengeBytes(challenge)),
        seconds,
      ),
    );
    return JSON.parse(json) as RegisteredKey;
  }

  /** {@link verifyAssertion}. */
  verifyAssertion(
    key: RegisteredKey,
    assertion: Assertion,
    clientData: Uint8Array | string,
  ): { counter: number } {
    return verifyAssertion(key, assertion, clientData);
  }
}

/**
 * Verifies a request's assertion with the device's registered key. `clientData` is what the
 * device signed, rebuilt from the request (`requestData(method, path, body)` for HTTP). Throws an
 * {@link AttestationError} if refused (`counter_replay`, `bad_signature`, ...); otherwise store the
 * returned counter as `key.counter`.
 */
export function verifyAssertion(
  key: RegisteredKey,
  assertion: Assertion,
  clientData: Uint8Array | string,
): { counter: number } {
  const json = call(() =>
    ffi.verifyAssertion(
      JSON.stringify(key),
      JSON.stringify(assertion),
      buffer(toBytes(clientData)),
    ),
  );
  return JSON.parse(json) as { counter: number };
}

/** The built-in allowlist of alternative operating systems' boot keys (GrapheneOS, per device). */
export function knownOsBootKeys(): BootKey[] {
  return JSON.parse(ffi.knownOsBootKeysJson()) as BootKey[];
}
