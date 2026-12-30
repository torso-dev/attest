import CryptoKit
import DeviceCheck
import Foundation

/// App Attest for the `TorsoAttest` Turbo Module (`RCTTorsoAttest.mm`): plain Objective-C types in
/// and out, bytes as unpadded base64url, failures as an `NSError` carrying a stable code under
/// `codeKey` (`unsupported`, `key_invalid` or `failed`).
///
/// Each scope has one App Attest key. Its ID (Apple's base64) is kept in `UserDefaults`, which goes
/// with the app: App Attest keys don't survive a reinstall either, and a backup restored onto
/// another device brings an ID whose key isn't there, which `sign` reports as `key_invalid`.
@objc(TorsoAttestBridge)
public final class TorsoAttestBridge: NSObject {
  /// The `NSError` userInfo key holding the failure's stable code.
  @objc public static let codeKey = "TorsoAttestCode"

  /// One App Attest call at a time, so assertion counters reach JavaScript in the order they
  /// were made.
  private let queue = DispatchQueue(label: "dev.torso.attest")

  /// `nil` when this device can attest, otherwise why not.
  @objc public func unsupportedReason() -> String? {
    #if targetEnvironment(simulator)
      return "simulator"
    #else
      return DCAppAttestService.shared.isSupported ? nil : "not_supported"
    #endif
  }

  /// Makes a new App Attest key for `scope` and attests it over the base64url `challenge`:
  /// `platform`, `keyId` (base64url) and `attestation` (the CBOR object, base64url).
  @objc public func attest(
    _ scope: String,
    challenge: String,
    completion: @escaping ([String: String]?, NSError?) -> Void
  ) {
    queue.async {
      if let reason = self.unsupportedReason() {
        completion(nil, Self.error("unsupported", reason))
        return
      }
      guard let challengeBytes = Base64URL.decode(challenge), !challengeBytes.isEmpty else {
        completion(nil, Self.error("failed", "challenge is not base64url"))
        return
      }
      let clientDataHash = Data(SHA256.hash(data: challengeBytes))
      let service = DCAppAttestService.shared
      let done = DispatchSemaphore(value: 0)
      service.generateKey { keyId, error in
        guard let keyId, error == nil else {
          completion(nil, Self.wrap(error, "generating the key failed"))
          done.signal()
          return
        }
        service.attestKey(keyId, clientDataHash: clientDataHash) { object, error in
          defer { done.signal() }
          guard let object, error == nil, let raw = Data(base64Encoded: keyId) else {
            completion(nil, Self.wrap(error, "attesting the key failed"))
            return
          }
          UserDefaults.standard.set(keyId, forKey: Self.defaultsKey(scope))
          completion(
            [
              "platform": "ios",
              "keyId": Base64URL.encode(raw),
              "attestation": Base64URL.encode(object),
            ],
            nil
          )
        }
      }
      done.wait()
    }
  }

  /// An App Attest assertion over the base64url `data` with the key for `scope`, which must be
  /// `keyId` (base64url). Returns the CBOR assertion, base64url.
  @objc public func sign(
    _ scope: String,
    keyId: String,
    data: String,
    completion: @escaping (String?, NSError?) -> Void
  ) {
    queue.async {
      guard let stored = UserDefaults.standard.string(forKey: Self.defaultsKey(scope)),
        let raw = Data(base64Encoded: stored), Base64URL.encode(raw) == keyId
      else {
        completion(nil, Self.error("key_invalid", "no key \(keyId) for scope '\(scope)'"))
        return
      }
      guard let bytes = Base64URL.decode(data) else {
        completion(nil, Self.error("failed", "data to sign is not base64url"))
        return
      }
      let done = DispatchSemaphore(value: 0)
      DCAppAttestService.shared.generateAssertion(
        stored, clientDataHash: Data(SHA256.hash(data: bytes))
      ) { assertion, error in
        defer { done.signal() }
        if let error = error as? DCError, error.code == .invalidKey {
          // The key is gone (a reinstall, or a backup restored onto another device).
          UserDefaults.standard.removeObject(forKey: Self.defaultsKey(scope))
          completion(nil, Self.error("key_invalid", "the App Attest key is no longer valid"))
          return
        }
        guard let assertion, error == nil else {
          completion(nil, Self.wrap(error, "generating the assertion failed"))
          return
        }
        completion(Base64URL.encode(assertion), nil)
      }
      done.wait()
    }
  }

  /// The key ID for `scope`, base64url, or `nil`.
  @objc public func storedKeyId(_ scope: String) -> String? {
    guard let stored = UserDefaults.standard.string(forKey: Self.defaultsKey(scope)),
      let raw = Data(base64Encoded: stored)
    else {
      return nil
    }
    return Base64URL.encode(raw)
  }

  /// Forgets the key for `scope`. App Attest has no delete: the key is simply never used again.
  @objc public func deleteKey(_ scope: String) {
    UserDefaults.standard.removeObject(forKey: Self.defaultsKey(scope))
  }

  private static func defaultsKey(_ scope: String) -> String {
    "dev.torso.attest.keyId.\(scope)"
  }

  private static func wrap(_ error: Error?, _ fallback: String) -> NSError {
    if let error = error as? DCError, error.code == .featureUnsupported {
      return Self.error("unsupported", "not_supported")
    }
    let reason = error.map { "\(fallback): \(String(describing: $0))" } ?? fallback
    return Self.error("failed", reason)
  }

  private static func error(_ code: String, _ reason: String) -> NSError {
    NSError(
      domain: "TorsoAttest", code: 1,
      userInfo: [NSLocalizedDescriptionKey: reason, codeKey: code])
  }
}

/// Unpadded base64url.
enum Base64URL {
  static func encode(_ data: Data) -> String {
    data.base64EncodedString()
      .replacingOccurrences(of: "+", with: "-")
      .replacingOccurrences(of: "/", with: "_")
      .replacingOccurrences(of: "=", with: "")
  }

  static func decode(_ text: String) -> Data? {
    var s = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    while s.count % 4 != 0 {
      s += "="
    }
    return Data(base64Encoded: s)
  }
}
