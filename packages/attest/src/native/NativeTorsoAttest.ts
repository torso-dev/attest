// The codegen spec of the `TorsoAttest` Turbo Module (`codegenConfig` in package.json):
// `ios/RCTTorsoAttest.mm` (with `ios/TorsoAttestBridge.swift`) and
// `android/.../TorsoAttestModule.kt` implement it. Codegen has no byte type, so bytes cross the
// bridge as unpadded base64url strings.
//
// Rejections carry one of these codes as their `code`:
// - `unsupported`: this device can't attest (the message says why).
// - `key_invalid`: the key for this scope is gone (an app reinstall restored from a backup, a
//   device migration): attest again.
// - `failed`: anything else.
import { TurboModuleRegistry, type TurboModule } from "react-native";

/** What `attest` returns: the wire `Attestation` without its version. */
export type NativeAttestation = {
  /** `ios` or `android`. */
  platform: string;
  /** base64url SHA-256 of the uncompressed public key. */
  keyId: string;
  /** base64url: the CBOR attestation object (iOS) or the concatenated DER chain (Android). */
  attestation: string;
};

export interface Spec extends TurboModule {
  /**
   * `null` when this device can attest, otherwise why not: `simulator` or `not_supported` (iOS),
   * `no_hardware_keystore` (Android).
   */
  unsupportedReason(): Promise<string | null>;
  /**
   * Makes a new hardware key for `scope`, replacing any it had, and attests it over the
   * base64url `challenge`.
   */
  attest(scope: string, challenge: string): Promise<NativeAttestation>;
  /**
   * Signs the base64url `data` with the key for `scope`, which must have ID `keyId`. Returns the
   * wire assertion bytes, base64url. Never creates a key.
   */
  sign(scope: string, keyId: string, data: string): Promise<string>;
  /** The key ID for `scope`, or `null` if it has none. */
  storedKeyId(scope: string): Promise<string | null>;
  /** Forgets the key for `scope`, if any. */
  deleteKey(scope: string): Promise<void>;
}

/** The module's name, as registered on both platforms. */
export const NATIVE_MODULE_NAME = "TorsoAttest";

/**
 * The native module, or `null` if the app doesn't link it. A function rather than the usual
 * default export, so that importing the package doesn't throw; codegen finds the call wherever it
 * is.
 */
export function getNativeTorsoAttest(): Spec | null {
  return TurboModuleRegistry.get<Spec>("TorsoAttest") ?? null;
}
