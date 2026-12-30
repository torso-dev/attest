/**
 * Torso Attest on the web and in Node: no hardware attestation, so every client call reports
 * `unsupported` (send requests unattested). The server-side verifier is `@torso/attest/server`.
 * React Native resolves this package to `index.native.ts` instead.
 */
import { createClient } from "./client";

export * from "./shared";

const client = createClient(null, "web");

/** Whether this device can attest: never, here. */
export const isSupported = client.isSupported;
/** `{ unsupported: "web" }`. */
export const getAttestedKey = client.getAttestedKey;
/** Throws: there is no key to sign with here. */
export const sign = client.sign;
/** `null`. */
export const storedKeyId = client.storedKeyId;
/** Does nothing. */
export const deleteKey = client.deleteKey;
