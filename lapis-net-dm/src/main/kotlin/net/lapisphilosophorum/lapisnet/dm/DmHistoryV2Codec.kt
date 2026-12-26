package net.lapisphilosophorum.lapisnet.dm

import net.lapisphilosophorum.lapisnet.storage.atrest.AtRestAead
import java.nio.ByteBuffer

private val V2_MAGIC = "LNDH".toByteArray(Charsets.US_ASCII)
private const val GCM_TAG_BYTES = AtRestAead.OVERHEAD_BYTES - AtRestAead.NONCE_LENGTH

/**
 * The outer layout of a version 2 conversation file, one segment per month:
 * ```
 * "LNDH" | 2 | segCount(u16) | keyId(16)*segCount | (sealedLen u32 | nonce(12) | ciphertext + tag(16))*segCount
 * AAD(segment i) = "LNDH" | 2 | ownerHash(32) | nameTag(32) | segCount(u16) | all keyIds | i(u16)
 * ```
 * `sealedLen` counts ciphertext and tag. Segments are in ascending month order, but the month is not written: only
 * `keys.bin` knows which month a key id stands for. Every segment authenticates the whole key id list, so segments
 * cannot be removed or reordered. This object does not encrypt.
 */
internal object DmHistoryV2Codec {
    const val VERSION: Byte = 2
    const val HEADER_BYTES = 4 + 1 + 2

    /** Bytes of one segment beyond its plaintext. */
    const val SEGMENT_OVERHEAD_BYTES = KEY_ID_BYTES + 4 + AtRestAead.OVERHEAD_BYTES

    class SealInput(
        val keyId: ByteArray,
        val plain: ByteArray,
    )

    class Segment(
        val keyId: ByteArray,
        /** `nonce | ciphertext + tag`. */
        val sealed: ByteArray,
        val aad: ByteArray,
    )

    /** [seal] turns (segment index, AAD, plaintext) into `nonce | ciphertext + tag`. */
    fun encode(
        tag: ByteArray,
        ownerHash: ByteArray,
        segments: List<SealInput>,
        seal: (Int, ByteArray, ByteArray) -> ByteArray,
    ): ByteArray {
        require(segments.size in 1..0xFFFF) { "invalid segment count" }
        val keyIds = segments.map { it.keyId }
        val sealed = segments.mapIndexed { i, segment -> seal(i, aad(ownerHash, tag, keyIds, i), segment.plain) }
        val buffer =
            ByteBuffer.allocate(HEADER_BYTES + keyIds.size * KEY_ID_BYTES + sealed.sumOf { 4 + it.size })
        buffer.put(V2_MAGIC)
        buffer.put(VERSION)
        buffer.putShort(segments.size.toShort())
        keyIds.forEach { buffer.put(it) }
        sealed.forEach {
            buffer.putInt(it.size - AtRestAead.NONCE_LENGTH)
            buffer.put(it)
        }
        return buffer.array()
    }

    /** @throws MalformedDmHistoryException if the layout is off. Nothing is decrypted or authenticated. */
    fun decode(
        bytes: ByteArray,
        tag: ByteArray,
        ownerHash: ByteArray,
        maxSegments: Int,
    ): List<Segment> {
        val buffer = ByteBuffer.wrap(bytes)
        if (buffer.remaining() < HEADER_BYTES) throw MalformedDmHistoryException("truncated header")
        val magic = ByteArray(V2_MAGIC.size).also { buffer.get(it) }
        if (!magic.contentEquals(V2_MAGIC) || buffer.get() != VERSION) {
            throw MalformedDmHistoryException("not a version 2 file")
        }
        val count = buffer.getShort().toInt() and 0xFFFF
        if (count < 1 || count > maxSegments || buffer.remaining() < count.toLong() * KEY_ID_BYTES) {
            throw MalformedDmHistoryException("invalid segment count")
        }
        val keyIds = List(count) { ByteArray(KEY_ID_BYTES).also { buffer.get(it) } }
        if (keyIds.map { it.contentToString() }.toSet().size != count) {
            throw MalformedDmHistoryException("duplicate key id")
        }
        val segments =
            List(count) { i ->
                if (buffer.remaining() < 4 + AtRestAead.OVERHEAD_BYTES) {
                    throw MalformedDmHistoryException("truncated segment")
                }
                val length = buffer.getInt()
                if (length < GCM_TAG_BYTES || length > buffer.remaining() - AtRestAead.NONCE_LENGTH) {
                    throw MalformedDmHistoryException("invalid segment length")
                }
                val sealed = ByteArray(AtRestAead.NONCE_LENGTH + length).also { buffer.get(it) }
                Segment(keyIds[i], sealed, aad(ownerHash, tag, keyIds, i))
            }
        if (buffer.hasRemaining()) throw MalformedDmHistoryException("trailing bytes")
        return segments
    }

    private fun aad(
        ownerHash: ByteArray,
        tag: ByteArray,
        keyIds: List<ByteArray>,
        index: Int,
    ): ByteArray {
        val buffer =
            ByteBuffer.allocate(V2_MAGIC.size + 1 + ownerHash.size + tag.size + 2 + keyIds.size * KEY_ID_BYTES + 2)
        buffer.put(V2_MAGIC)
        buffer.put(VERSION)
        buffer.put(ownerHash)
        buffer.put(tag)
        buffer.putShort(keyIds.size.toShort())
        keyIds.forEach { buffer.put(it) }
        buffer.putShort(index.toShort())
        return buffer.array()
    }
}
