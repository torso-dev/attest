package dev.torso.attest

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.math.BigInteger
import java.nio.ByteBuffer
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.ProviderException
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec

/** A failure with a stable code for JavaScript: [UNSUPPORTED], [KEY_INVALID] or [FAILED]. */
class AttestException(val code: String, message: String, cause: Throwable? = null) :
    Exception(message, cause) {
  companion object {
    const val UNSUPPORTED = "unsupported"
    const val KEY_INVALID = "key_invalid"
    const val FAILED = "failed"
  }
}

/** An attested key: its ID and its certificate chain (leaf first, concatenated DER). */
class Attested(val keyId: ByteArray, val chain: ByteArray)

/**
 * Hardware-bound P-256 keys in the Android Keystore, one per scope, attested with Android Key
 * Attestation (not Play Integrity: no Google services needed, so GrapheneOS and other
 * alternative operating systems work). StrongBox when the device has it, otherwise the TEE.
 *
 * Assertions sign `"torso-attest/android-assertion/1" ‖ counter (8 bytes, big-endian) ‖
 * SHA-256(data)` with `SHA256withECDSA`; the wire bytes are the counter then the DER signature
 * (docs/attest/protocol.md). The counter is per key, kept in `SharedPreferences` under the key's
 * ID, and written before each signature, so no counter is ever used twice; a backup restored
 * onto a new install meets a new key and so a fresh counter.
 */
object AttestKeys {
  private const val PROVIDER = "AndroidKeyStore"
  private const val PREFERENCES = "dev.torso.attest"
  private val DOMAIN = "torso-attest/android-assertion/1".toByteArray(Charsets.US_ASCII)
  private val LOCK = Any()

  private fun alias(scope: String) = "dev.torso.attest.$scope"

  private fun keyStore(): KeyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }

  /** `null` when this device can attest, as far as can be known without making a key. */
  fun unsupportedReason(context: Context): String? {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
        !context.packageManager.hasSystemFeature(PackageManager.FEATURE_HARDWARE_KEYSTORE)) {
      return "no_hardware_keystore"
    }
    return null
  }

  /** Makes a new key for [scope], replacing any it had, attested over [challenge]. */
  fun attest(context: Context, scope: String, challenge: ByteArray): Attested =
      synchronized(LOCK) {
        unsupportedReason(context)?.let { throw AttestException(AttestException.UNSUPPORTED, it) }
        if (challenge.isEmpty() || challenge.size > 128) {
          throw AttestException(AttestException.FAILED, "the challenge must be 1 to 128 bytes")
        }
        val alias = alias(scope)
        val ks = keyStore()
        storedKeyId(scope)?.let { forgetCounter(context, it) }
        ks.deleteEntry(alias)
        generate(alias, challenge)
        val entry = ks.getEntry(alias, null) as? KeyStore.PrivateKeyEntry
            ?: throw AttestException(AttestException.FAILED, "the new key isn't in the Keystore")
        if (!isHardware(entry.privateKey)) {
          // An emulator, or a device without a working TEE: its attestation is software-signed
          // and every verifier refuses it.
          ks.deleteEntry(alias)
          throw AttestException(AttestException.UNSUPPORTED, "no_hardware_keystore")
        }
        val chain = ks.getCertificateChain(alias)
            ?: throw AttestException(AttestException.FAILED, "the key has no attestation chain")
        val keyId = keyId(entry.certificate.publicKey as ECPublicKey)
        Attested(keyId, chain.fold(ByteArray(0)) { acc, cert -> acc + cert.encoded })
      }

  /** An assertion over [data] with the key for [scope], which must be [keyId]. */
  fun sign(context: Context, scope: String, keyId: ByteArray, data: ByteArray): ByteArray =
      synchronized(LOCK) {
        val entry = keyStore().getEntry(alias(scope), null) as? KeyStore.PrivateKeyEntry
            ?: throw AttestException(AttestException.KEY_INVALID, "no key for scope '$scope'")
        val actual = keyId(entry.certificate.publicKey as ECPublicKey)
        if (!actual.contentEquals(keyId)) {
          throw AttestException(AttestException.KEY_INVALID, "scope '$scope' has a different key")
        }
        val counter = nextCounter(context, actual)
        val message = ByteBuffer.allocate(DOMAIN.size + 8 + 32)
            .put(DOMAIN)
            .putLong(counter)
            .put(MessageDigest.getInstance("SHA-256").digest(data))
            .array()
        val signature = Signature.getInstance("SHA256withECDSA").run {
          initSign(entry.privateKey)
          update(message)
          sign()
        }
        ByteBuffer.allocate(8 + signature.size).putLong(counter).put(signature).array()
      }

  /** The key ID for [scope], or `null` if it has no key. */
  fun storedKeyId(scope: String): ByteArray? {
    val cert = keyStore().getCertificate(alias(scope)) ?: return null
    return keyId(cert.publicKey as ECPublicKey)
  }

  /** Deletes the key for [scope], if any. */
  fun delete(context: Context, scope: String) {
    synchronized(LOCK) {
      storedKeyId(scope)?.let { forgetCounter(context, it) }
      keyStore().deleteEntry(alias(scope))
    }
  }

  private fun generate(alias: String, challenge: ByteArray) {
    try {
      generate(alias, challenge, strongBox = true)
      return
    } catch (e: StrongBoxUnavailableException) {
      // No StrongBox: the TEE below.
    } catch (e: ProviderException) {
      // Some devices wrap StrongBoxUnavailableException, and some StrongBox implementations fail
      // to attest: the TEE below either way.
    }
    keyStore().deleteEntry(alias)
    try {
      generate(alias, challenge, strongBox = false)
    } catch (e: ProviderException) {
      throw AttestException(
          AttestException.UNSUPPORTED, "no_hardware_keystore", e)
    }
  }

  private fun generate(alias: String, challenge: ByteArray, strongBox: Boolean) {
    val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
        .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
        .setDigests(KeyProperties.DIGEST_SHA256)
        .setAttestationChallenge(challenge)
        .apply { if (strongBox) setIsStrongBoxBacked(true) }
        .build()
    KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER).run {
      initialize(spec)
      generateKeyPair()
    }
  }

  private fun isHardware(key: PrivateKey): Boolean = try {
    val info = KeyFactory.getInstance(key.algorithm, PROVIDER).getKeySpec(key, KeyInfo::class.java)
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
      info.securityLevel != KeyProperties.SECURITY_LEVEL_SOFTWARE
    } else {
      @Suppress("DEPRECATION")
      info.isInsideSecureHardware
    }
  } catch (e: Exception) {
    // Unknown: let the server's verifier decide from the attestation.
    true
  }

  /** SHA-256 of the uncompressed point `04 ‖ x ‖ y`, as App Attest defines its key IDs. */
  private fun keyId(key: ECPublicKey): ByteArray {
    val point = ByteArray(65)
    point[0] = 4
    fixed(key.w.affineX).copyInto(point, 1)
    fixed(key.w.affineY).copyInto(point, 33)
    return MessageDigest.getInstance("SHA-256").digest(point)
  }

  /** A coordinate as exactly 32 big-endian bytes. */
  private fun fixed(n: BigInteger): ByteArray {
    val raw = n.toByteArray()
    return when {
      raw.size == 32 -> raw
      raw.size > 32 -> raw.copyOfRange(raw.size - 32, raw.size)
      else -> ByteArray(32 - raw.size) + raw
    }
  }

  private fun counterKey(keyId: ByteArray) =
      "counter." + keyId.joinToString("") { "%02x".format(it) }

  /** The next counter for [keyId], written (synchronously) before it is used. */
  private fun nextCounter(context: Context, keyId: ByteArray): Long {
    val prefs = context.getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE)
    val next = prefs.getLong(counterKey(keyId), 0) + 1
    if (!prefs.edit().putLong(counterKey(keyId), next).commit()) {
      throw AttestException(AttestException.FAILED, "could not store the assertion counter")
    }
    return next
  }

  private fun forgetCounter(context: Context, keyId: ByteArray) {
    context.getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE)
        .edit()
        .remove(counterKey(keyId))
        .commit()
  }
}
