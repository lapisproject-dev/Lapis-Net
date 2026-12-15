package net.lapisphilosophorum.lapisnet.storage.atrest

import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.HKDFParameters
import java.security.GeneralSecurityException
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

private const val NONCE_BYTES = 12
private const val GCM_TAG_BYTES = 16

/** Key derivation for stores that encrypt at rest. */
object AtRestKeys {
    /** HKDF-SHA256 with an empty salt. The caller owns (and zeroises) [ikm] and the result. */
    fun hkdf(
        ikm: ByteArray,
        info: ByteArray,
        length: Int = 32,
    ): ByteArray {
        val generator = HKDFBytesGenerator(SHA256Digest())
        generator.init(HKDFParameters(ikm, ByteArray(0), info))
        return ByteArray(length).also { generator.generateBytes(it, 0, length) }
    }
}

/**
 * AES-256-GCM for files on disk: `magic | version(1) | nonce(12) | ciphertext + tag(16)`, a fresh random nonce per
 * [seal]. Takes ownership of [key]: [close] zeroises it, and every later use throws [IllegalStateException].
 */
class AtRestAead(
    private val key: ByteArray,
    private val random: SecureRandom,
) : AutoCloseable {
    private val lock = Any()
    private var closed = false

    /** The complete file content for [plain]. */
    fun seal(
        magic: ByteArray,
        version: Byte,
        aad: ByteArray,
        plain: ByteArray,
    ): ByteArray {
        val nonce = ByteArray(NONCE_BYTES).also(random::nextBytes)
        val sealed = cipher(Cipher.ENCRYPT_MODE, nonce, aad).doFinal(plain)
        return magic + byteArrayOf(version) + nonce + sealed
    }

    /**
     * The plaintext of [bytes], whose first [headerBytes] are the header ending in the nonce, or `null` if [bytes]
     * is too short or does not authenticate.
     */
    fun open(
        bytes: ByteArray,
        headerBytes: Int,
        aad: ByteArray,
    ): ByteArray? {
        if (headerBytes < NONCE_BYTES || bytes.size < headerBytes + GCM_TAG_BYTES) return null
        val nonce = bytes.copyOfRange(headerBytes - NONCE_BYTES, headerBytes)
        return try {
            cipher(Cipher.DECRYPT_MODE, nonce, aad).doFinal(bytes, headerBytes, bytes.size - headerBytes)
        } catch (_: GeneralSecurityException) {
            null
        }
    }

    private fun cipher(
        mode: Int,
        nonce: ByteArray,
        aad: ByteArray,
    ): Cipher =
        synchronized(lock) {
            check(!closed) { "the store is closed" }
            Cipher.getInstance("AES/GCM/NoPadding").also {
                it.init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(GCM_TAG_BYTES * 8, nonce))
                it.updateAAD(aad)
            }
        }

    override fun close() {
        synchronized(lock) {
            closed = true
            key.fill(0)
        }
    }

    override fun toString(): String = "AtRestAead(REDACTED)"

    companion object {
        /** Bytes [seal] adds to the plaintext beyond magic and version: nonce and authentication tag. */
        const val OVERHEAD_BYTES: Int = NONCE_BYTES + GCM_TAG_BYTES

        /** Length of the nonce that ends the header. */
        const val NONCE_LENGTH: Int = NONCE_BYTES
    }
}

/** HMAC-SHA256 file names that do not reveal what they stand for. Takes ownership of [key], like [AtRestAead]. */
class AtRestNameTagger(
    private val key: ByteArray,
) : AutoCloseable {
    private val lock = Any()
    private var closed = false

    fun tag(
        domain: ByteArray,
        data: ByteArray,
    ): ByteArray =
        synchronized(lock) {
            check(!closed) { "the store is closed" }
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(key, "HmacSHA256"))
            mac.update(domain)
            mac.doFinal(data)
        }

    override fun close() {
        synchronized(lock) {
            closed = true
            key.fill(0)
        }
    }

    override fun toString(): String = "AtRestNameTagger(REDACTED)"
}
