import { describe, expect, it } from "vitest";

import { base64url, fromBase64url, requestData, utf8 } from "../src/bytes";
import { AttestKeyError, createClient } from "../src/client";
import * as web from "../src/index";
import type { NativeAttestation, Spec } from "../src/native/NativeTorsoAttest";

/** A stand-in for the Turbo Module: records calls, answers from a script. */
function fakeNative(overrides: Partial<Spec> = {}): Spec & { calls: unknown[][] } {
  const calls: unknown[][] = [];
  const keys = new Map<string, string>();
  const native = {
    calls,
    getConstants: () => ({}),
    async unsupportedReason() {
      calls.push(["unsupportedReason"]);
      return null;
    },
    async attest(scope: string, challenge: string): Promise<NativeAttestation> {
      calls.push(["attest", scope, challenge]);
      keys.set(scope, "KEY");
      return { platform: "android", keyId: "KEY", attestation: "CHAIN" };
    },
    async sign(scope: string, keyId: string, data: string) {
      calls.push(["sign", scope, keyId, data]);
      if (keys.get(scope) !== keyId) {
        throw Object.assign(new Error("no key"), { code: "key_invalid" });
      }
      return "SIG";
    },
    async storedKeyId(scope: string) {
      return keys.get(scope) ?? null;
    },
    async deleteKey(scope: string) {
      keys.delete(scope);
    },
    ...overrides,
  };
  return native as unknown as Spec & { calls: unknown[][] };
}

describe("client", () => {
  it("attests and returns the wire attestation", async () => {
    const native = fakeNative();
    const client = createClient(native, "module_missing");
    const challenge = new Uint8Array([1, 2, 3, 250]);
    const result = await client.getAttestedKey(challenge);
    expect(result).toEqual({ v: 1, platform: "android", keyId: "KEY", attestation: "CHAIN" });
    expect(native.calls).toContainEqual(["attest", "default", base64url(challenge)]);
    // A string challenge is passed through as the base64url the server sent.
    await client.getAttestedKey("abc_-", { scope: "cloud" });
    expect(native.calls).toContainEqual(["attest", "cloud", "abc_-"]);
    expect(await client.storedKeyId({ scope: "cloud" })).toBe("KEY");
  });

  it("signs bytes or UTF-8 with the scope's key", async () => {
    const native = fakeNative();
    const client = createClient(native, "module_missing");
    await client.getAttestedKey("AA");
    const assertion = await client.sign("KEY", "héllo");
    expect(assertion).toEqual({ v: 1, keyId: "KEY", assertion: "SIG" });
    expect(native.calls).toContainEqual(["sign", "default", "KEY", base64url(utf8("héllo"))]);
  });

  it("maps a lost key to key_invalid", async () => {
    const client = createClient(fakeNative(), "module_missing");
    const error = await client.sign("GONE", "x").catch((e: unknown) => e);
    expect(error).toBeInstanceOf(AttestKeyError);
    expect((error as AttestKeyError).code).toBe("key_invalid");
  });

  it("reports unsupported devices instead of throwing", async () => {
    const simulator = createClient(
      fakeNative({ unsupportedReason: async () => "simulator" }),
      "module_missing",
    );
    expect(await simulator.getAttestedKey("AA")).toEqual({ unsupported: "simulator" });
    expect(await simulator.isSupported()).toEqual({ supported: false, reason: "simulator" });

    const refused = createClient(
      fakeNative({
        attest: async () => {
          throw Object.assign(new Error("no_hardware_keystore"), { code: "unsupported" });
        },
      }),
      "module_missing",
    );
    expect(await refused.getAttestedKey("AA")).toEqual({ unsupported: "no_hardware_keystore" });

    const unlinked = createClient(null, "module_missing");
    expect(await unlinked.getAttestedKey("AA")).toEqual({ unsupported: "module_missing" });
    expect(await unlinked.storedKeyId()).toBeNull();
  });

  it("other native failures throw", async () => {
    const client = createClient(
      fakeNative({
        attest: async () => {
          throw Object.assign(new Error("keystore exploded"), { code: "failed" });
        },
      }),
      "module_missing",
    );
    const error = await client.getAttestedKey("AA").catch((e: unknown) => e);
    expect(error).toBeInstanceOf(AttestKeyError);
    expect((error as AttestKeyError).code).toBe("failed");
  });

  it("is unsupported on the web", async () => {
    expect(await web.isSupported()).toEqual({ supported: false, reason: "web" });
    expect(await web.getAttestedKey("AA")).toEqual({ unsupported: "web" });
    await expect(web.sign("KEY", "x")).rejects.toBeInstanceOf(AttestKeyError);
    expect(await web.storedKeyId()).toBeNull();
  });
});

describe("bytes", () => {
  it("round-trips base64url", () => {
    for (let n = 0; n < 40; n++) {
      const bytes = Uint8Array.from({ length: n }, (_, i) => (i * 37 + n) & 0xff);
      const text = base64url(bytes);
      expect(text).toBe(Buffer.from(bytes).toString("base64url"));
      expect(fromBase64url(text)).toEqual(bytes);
      expect(fromBase64url(Buffer.from(bytes).toString("base64"))).toEqual(bytes);
    }
    expect(() => fromBase64url("a")).toThrow("not base64url");
    expect(() => fromBase64url("a*b")).toThrow("not base64url");
  });

  it("encodes UTF-8 like the platform", () => {
    const text = "aé€😀";
    expect(utf8(text)).toEqual(new Uint8Array(Buffer.from(text, "utf8")));
  });

  it("builds request client data", () => {
    expect(new TextDecoder().decode(requestData("post", "/v1/x?y=1", '{"a":1}'))).toBe(
      'POST /v1/x?y=1\n{"a":1}',
    );
    expect(requestData("GET", "/")).toEqual(utf8("GET /\n"));
  });
});
