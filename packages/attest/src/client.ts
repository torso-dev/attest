/**
 * The device side, over whichever native module the platform has (none on the web). The
 * React Native entry passes the Turbo Module; the web entry passes `null`, so every call reports
 * `unsupported`.
 */
import { base64url, toBytes } from "./bytes";
import type { Spec } from "./native/NativeTorsoAttest";
import type { Assertion, Attestation, Platform } from "./types";

/** The scope used when none is given. */
export const DEFAULT_SCOPE = "default";

/** Options shared by the client functions. */
export interface ScopeOptions {
  /**
   * Which of the app's keys: each scope has its own key, registered separately (one per server
   * that verifies them, say). Default `"default"`.
   */
  scope?: string;
}

/** Why a device can't attest. */
export type UnsupportedReason =
  | "web"
  | "module_missing"
  | "simulator"
  | "os_version"
  | "not_supported"
  | "no_hardware_keystore"
  | (string & {});

/** {@link AttestClient.getAttestedKey}'s result when the device can't attest. */
export interface Unsupported {
  unsupported: UnsupportedReason;
}

/** A device-side failure other than "unsupported". */
export class AttestKeyError extends Error {
  override readonly name = "AttestKeyError";
  /**
   * `key_invalid`: the key is gone (a restore onto a new install or device): attest again.
   * `no_key`: nothing is registered for the scope. `failed`: anything else.
   */
  readonly code: "key_invalid" | "no_key" | "failed";

  constructor(code: AttestKeyError["code"], message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.code = code;
  }
}

/** The device-side API. */
export interface AttestClient {
  /** Whether this device can attest, and if not, why. */
  isSupported(): Promise<{ supported: true } | { supported: false; reason: UnsupportedReason }>;
  /**
   * Makes a hardware key for the scope (replacing its old one) and attests it over the server's
   * challenge. Send the result to the server as is. `{ unsupported }` on devices that can't
   * attest: send the request unattested and let the server decide.
   */
  getAttestedKey(
    challenge: Uint8Array | string,
    options?: ScopeOptions,
  ): Promise<Attestation | Unsupported>;
  /**
   * Signs `data` (bytes, or a string as UTF-8) with the scope's key: an {@link Assertion} to send
   * with the request. For HTTP, sign `requestData(method, path, body)`.
   */
  sign(keyId: string, data: Uint8Array | string, options?: ScopeOptions): Promise<Assertion>;
  /** The scope's key ID, or `null` if it has none: whether to register first. */
  storedKeyId(options?: ScopeOptions): Promise<string | null>;
  /** Forgets the scope's key. The next {@link getAttestedKey} makes a new one. */
  deleteKey(options?: ScopeOptions): Promise<void>;
}

function errorCode(e: unknown): string | undefined {
  return typeof e === "object" && e !== null && "code" in e && typeof e.code === "string"
    ? e.code
    : undefined;
}

function wrap(e: unknown): AttestKeyError {
  const code = errorCode(e);
  const message = e instanceof Error ? e.message : String(e);
  return new AttestKeyError(code === "key_invalid" ? "key_invalid" : "failed", message, {
    cause: e,
  });
}

const scopeOf = (options?: ScopeOptions): string => options?.scope ?? DEFAULT_SCOPE;

/**
 * A client over `native` (`null` where there is none). `missing` is the reason reported then.
 */
export function createClient(native: Spec | null, missing: UnsupportedReason): AttestClient {
  const reason = async (): Promise<UnsupportedReason | null> => {
    if (native === null) {
      return missing;
    }
    return await native.unsupportedReason();
  };

  return {
    async isSupported() {
      const why = await reason();
      return why === null ? { supported: true } : { supported: false, reason: why };
    },

    async getAttestedKey(challenge, options) {
      const why = await reason();
      if (why !== null || native === null) {
        return { unsupported: why ?? missing };
      }
      const encoded = typeof challenge === "string" ? challenge : base64url(challenge);
      try {
        const result = await native.attest(scopeOf(options), encoded);
        return {
          v: 1,
          platform: result.platform as Platform,
          keyId: result.keyId,
          attestation: result.attestation,
        };
      } catch (e) {
        if (errorCode(e) === "unsupported") {
          return { unsupported: e instanceof Error ? e.message : "not_supported" };
        }
        throw wrap(e);
      }
    },

    async sign(keyId, data, options) {
      if (native === null) {
        throw new AttestKeyError("no_key", `attestation is unsupported here (${missing})`);
      }
      try {
        const assertion = await native.sign(scopeOf(options), keyId, base64url(toBytes(data)));
        return { v: 1, keyId, assertion };
      } catch (e) {
        throw wrap(e);
      }
    },

    async storedKeyId(options) {
      return native === null ? null : await native.storedKeyId(scopeOf(options));
    },

    async deleteKey(options) {
      if (native !== null) {
        await native.deleteKey(scopeOf(options));
      }
    },
  };
}
