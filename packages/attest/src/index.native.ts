/**
 * Torso Attest on React Native: App Attest on iOS, Android Key Attestation on Android, through the
 * `TorsoAttest` Turbo Module. Each install gets a hardware-bound P-256 key per scope; the server
 * verifies its attestation once (`@torso/attest/server`), then each request's assertion.
 *
 *     const { challenge } = await api.get("/attest/challenge");
 *     const attestation = await getAttestedKey(challenge);
 *     if ("unsupported" in attestation) { ... send unattested ... }
 *     else { await api.post("/attest/register", { challenge, attestation }); }
 *
 *     const body = JSON.stringify(report);
 *     const assertion = await sign(attestation.keyId, requestData("POST", "/v1/reports", body));
 */
import { createClient } from "./client";
import { getNativeTorsoAttest } from "./native/NativeTorsoAttest";

export * from "./shared";

const client = createClient(getNativeTorsoAttest(), "module_missing");

/** Whether this device can attest, and if not, why. */
export const isSupported = client.isSupported;
/** Makes and attests the scope's hardware key over the server's challenge. */
export const getAttestedKey = client.getAttestedKey;
/** Signs data with the scope's key. */
export const sign = client.sign;
/** The scope's key ID, or `null`. */
export const storedKeyId = client.storedKeyId;
/** Forgets the scope's key. */
export const deleteKey = client.deleteKey;
