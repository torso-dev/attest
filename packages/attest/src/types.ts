/**
 * The wire format (docs/attest/protocol.md), shared by the device client and the server. Bytes
 * are base64url without padding.
 */

/** The platforms with hardware attestation. */
export type Platform = "ios" | "android";

/**
 * What a device sends once, to register its key: the attestation over the server's challenge.
 * {@link getAttestedKey} returns it ready to send.
 */
export interface Attestation {
  /** The wire version: 1. */
  v: 1;
  platform: Platform;
  /** base64url of SHA-256 over the key's uncompressed P-256 point (App Attest's key ID). */
  keyId: string;
  /**
   * base64url. iOS: App Attest's CBOR attestation object. Android: the Keystore certificate chain,
   * leaf first, as concatenated DER certificates.
   */
  attestation: string;
}

/** What a device sends with each request: a signature by the attested key over the client data. */
export interface Assertion {
  /** The wire version: 1. */
  v: 1;
  keyId: string;
  /**
   * base64url. iOS: App Attest's CBOR assertion. Android: the counter (8 bytes, big-endian), then
   * the DER ECDSA signature.
   */
  assertion: string;
}

/** Where the key lives. */
export type SecurityLevel = "secure_enclave" | "tee" | "strongbox";

/** Android's verified boot state. */
export type BootState = "verified" | "self_signed" | "unverified" | "failed";

/**
 * How much of an Android device's boot chain must be vouched for, weakest first:
 * - `hardware`: a hardware-backed key, whatever the OS (the default; unlocked devices pass).
 * - `locked`: a locked bootloader running the maker's OS or an allowlisted one (GrapheneOS).
 * - `stock`: a locked bootloader running the maker's OS.
 */
export type Policy = "hardware" | "locked" | "stock";

/** What the verifier learned about the device. */
export interface Verdict {
  securityLevel: SecurityLevel;
  /** The pinned root the chain ended at. */
  root: string;
  /** iOS: the App Attest environment. */
  environment?: "production" | "development";
  /** Android: the strongest policy the device meets. */
  level?: Policy;
  bootState?: BootState;
  deviceLocked?: boolean;
  /** Hex: the digest of the key that signed the OS. */
  verifiedBootKey?: string;
  /** The allowlisted OS `verifiedBootKey` matched, such as `GrapheneOS (Pixel 8)`. */
  knownOs?: string;
  /** Android: `osVersion`, such as 160000 for Android 16. */
  osVersion?: number;
  /** Android: YYYYMM. */
  osPatchLevel?: number;
  vendorPatchLevel?: number;
  bootPatchLevel?: number;
  attestationVersion?: number;
  keyMintVersion?: number;
}

/**
 * What the server stores for a device after verifying its attestation. Pass it back to verify each
 * assertion, and update `counter` after each one.
 */
export interface RegisteredKey {
  v: 1;
  keyId: string;
  platform: Platform;
  /** base64url of the uncompressed P-256 point. */
  publicKey: string;
  /** The last counter accepted (0 straight after registration). */
  counter: number;
  /** iOS: `<Team ID>.<bundle ID>`. Android: the package name. */
  appId: string;
  verdict: Verdict;
  /** iOS: Apple's receipt (base64url), for the optional fraud-metric check with Apple. */
  receipt?: string;
}

/** Why the verifier refused an attestation or assertion. Stable: branch on these. */
export type AttestErrorCode =
  | "malformed"
  | "unsupported"
  | "platform_not_configured"
  | "invalid_config"
  | "untrusted_chain"
  | "expired"
  | "revoked"
  | "challenge_mismatch"
  | "key_id_mismatch"
  | "wrong_app"
  | "wrong_signer"
  | "software_key"
  | "key_not_generated"
  | "development_environment"
  | "boot_state"
  | "patch_level"
  | "bad_signature"
  | "counter_replay"
  | "wrong_key";

/** A verified boot key the `locked` policy accepts. */
export interface BootKey {
  /** Hex (any case; colons ignored). */
  key: string;
  /** Who signs that OS, such as `GrapheneOS (Pixel 8)`. */
  name: string;
}

/** Google's certificate status list, as fetched from https://android.googleapis.com/attestation/status. */
export interface RevocationList {
  entries: Record<string, { status: string; reason?: string; comment?: string }>;
}

/** The verifier's configuration. Configure the platforms your app ships on. */
export interface VerifierConfig {
  ios?: {
    /** The 10-character Apple Developer Team ID. */
    teamId: string;
    bundleId: string;
    /** Accept keys from App Attest's development environment. Default false. */
    allowDevelopment?: boolean;
  };
  android?: {
    /** The application ID. */
    packageName: string;
    /**
     * SHA-256 digests of the app's signing certificates, in hex (colons allowed) or base64. With
     * Play App Signing, Play's app signing key. Every certificate the device reports must be here.
     */
    signingCertDigests: string[];
    /** Default `hardware`. */
    policy?: Policy;
    /** Extra verified boot keys for `locked`, on top of the built-in GrapheneOS list. */
    bootKeys?: BootKey[];
    /** Whether the built-in list counts. Default true. */
    knownOsBootKeys?: boolean;
    /** The oldest OS patch level accepted, as YYYYMM. */
    minOsPatchLevel?: number;
    /** Accept chains with expired certificates (older factory-provisioned devices). Default false. */
    allowExpiredChain?: boolean;
    /** Google's status list, fetched and cached by you. Default: no revocation check. */
    revocations?: RevocationList;
  };
  /** Trust anchors (PEM or base64 DER) replacing the pinned ones, per platform. For tests. */
  roots?: { apple?: string[]; android?: string[] };
}
