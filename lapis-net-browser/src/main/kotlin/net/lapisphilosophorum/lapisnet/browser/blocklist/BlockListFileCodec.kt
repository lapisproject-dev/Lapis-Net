package net.lapisphilosophorum.lapisnet.browser.blocklist

import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
import java.nio.ByteBuffer

/** A block list plaintext is invalid. The message never contains a key. */
internal class MalformedBlockListException(
    message: String,
) : Exception(message)

/**
 * The plaintext of `block-list.bin` of [EncryptedFileBlockListStore], big-endian:
 * ```
 * version(u8)=1 | count(u16) | count * [ key(33) | state(u8: 1=MUTE, 2=BLOCK) | since(i64, epoch seconds) ]
 * ```
 */
internal object BlockListFileCodec {
    private const val VERSION: Byte = 1
    private const val KEY_BYTES = 33
    private const val STATE_MUTE: Byte = 1
    private const val STATE_BLOCK: Byte = 2
    const val PLAIN_HEADER_BYTES = 1 + 2
    const val ENTRY_BYTES = KEY_BYTES + 1 + Long.SIZE_BYTES

    fun encodePlain(entries: List<BlockListEntry>): ByteArray {
        val buffer = ByteBuffer.allocate(PLAIN_HEADER_BYTES + entries.size * ENTRY_BYTES)
        buffer.put(VERSION).putShort(entries.size.toShort())
        for (entry in entries) {
            buffer.put(entry.publicKey.bytes)
            buffer.put(if (entry.state == BlockState.MUTE) STATE_MUTE else STATE_BLOCK)
            buffer.putLong(entry.sinceEpochSecond)
        }
        return buffer.array()
    }

    /**
     * Strict: any deviation is an error and nothing is taken over partially.
     *
     * @throws MalformedBlockListException if anything is off.
     */
    fun decodePlain(plain: ByteArray): List<BlockListEntry> {
        val buffer = ByteBuffer.wrap(plain)
        if (buffer.remaining() < PLAIN_HEADER_BYTES) malformed("truncated header")
        if (buffer.get() != VERSION) malformed("unknown version")
        val count = buffer.getShort().toInt() and 0xFFFF
        if (count > BlockListLimits.MAX_ENTRIES) malformed("invalid count")
        if (buffer.remaining() != count * ENTRY_BYTES) malformed("invalid length")
        val seen = HashSet<Secp256k1PublicKey>()
        val result = ArrayList<BlockListEntry>(count)
        repeat(count) {
            val keyBytes = ByteArray(KEY_BYTES).also { buffer.get(it) }
            val key =
                try {
                    Secp256k1PublicKey(keyBytes)
                } catch (_: IllegalArgumentException) {
                    malformed("invalid key")
                }
            if (!seen.add(key)) malformed("duplicate key")
            val state =
                when (buffer.get()) {
                    STATE_MUTE -> BlockState.MUTE
                    STATE_BLOCK -> BlockState.BLOCK
                    else -> malformed("unknown state")
                }
            val since = buffer.getLong()
            if (since < 0) malformed("invalid time")
            result += BlockListEntry(key, state, since)
        }
        return result
    }

    private fun malformed(message: String): Nothing = throw MalformedBlockListException(message)
}
