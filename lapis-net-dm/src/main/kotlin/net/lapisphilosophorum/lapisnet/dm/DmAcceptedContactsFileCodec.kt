package net.lapisphilosophorum.lapisnet.dm

import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
import java.nio.ByteBuffer

/** An accepted-contacts plaintext is structurally invalid. The message never contains any key material. */
internal class MalformedDmAcceptedContactsException(
    message: String,
) : Exception(message)

/**
 * The plaintext of `contacts.bin` of [EncryptedFileDmAcceptedContactsStore], big-endian:
 * ```
 * count(u32) | count * compressed secp256k1 public key (33 bytes), least recently used first
 * ```
 */
internal object DmAcceptedContactsFileCodec {
    const val ENTRY_BYTES = 33
    const val PLAIN_HEADER_BYTES = 4

    fun encodePlain(peers: List<Secp256k1PublicKey>): ByteArray {
        val buffer = ByteBuffer.allocate(PLAIN_HEADER_BYTES + peers.size * ENTRY_BYTES)
        buffer.putInt(peers.size)
        peers.forEach { buffer.put(it.bytes) }
        return buffer.array()
    }

    /**
     * Any deviation is an error and nothing is taken over partially: the length must match the count exactly, the
     * count must not exceed [maxEntries], every key must be a valid curve point and no key may repeat.
     *
     * @throws MalformedDmAcceptedContactsException if anything is off.
     */
    fun decodePlain(
        plain: ByteArray,
        maxEntries: Int,
    ): List<Secp256k1PublicKey> {
        if (plain.size < PLAIN_HEADER_BYTES) throw MalformedDmAcceptedContactsException("truncated header")
        val buffer = ByteBuffer.wrap(plain)
        val count = buffer.getInt()
        if (count < 0 || count > maxEntries) throw MalformedDmAcceptedContactsException("invalid count")
        if (plain.size.toLong() != PLAIN_HEADER_BYTES + count.toLong() * ENTRY_BYTES) {
            throw MalformedDmAcceptedContactsException("length does not match the count")
        }
        val seen = HashSet<Secp256k1PublicKey>(count * 2)
        val result = ArrayList<Secp256k1PublicKey>(count)
        repeat(count) {
            val keyBytes = ByteArray(ENTRY_BYTES).also { buffer.get(it) }
            val key =
                try {
                    Secp256k1PublicKey(keyBytes)
                } catch (_: IllegalArgumentException) {
                    throw MalformedDmAcceptedContactsException("invalid key")
                }
            if (!seen.add(key)) throw MalformedDmAcceptedContactsException("duplicate key")
            result += key
        }
        return result
    }
}
