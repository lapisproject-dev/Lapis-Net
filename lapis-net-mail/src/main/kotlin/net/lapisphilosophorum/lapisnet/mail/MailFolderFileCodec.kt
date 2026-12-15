package net.lapisphilosophorum.lapisnet.mail

import java.nio.ByteBuffer

/** A stored mail folder file that authenticates but does not parse. The message never contains content. */
internal class MalformedMailFolderFileException(
    message: String,
) : RuntimeException(message)

internal class RawInboxEntry(
    val sequence: Long,
    val envelopeBytes: ByteArray,
    val bodyBytes: ByteArray,
)

internal class RawSentEntry(
    val sequence: Long,
    val envelopeBytes: ByteArray,
    val plainBody: ByteArray,
    val sealedBody: ByteArray?,
)

/**
 * The plaintext of one stored mail. All integers are big-endian.
 *
 * ```
 * inbox: seq(u64) | envLen(u32) | envelope | bodyLen(u32) | body          (body = MessageBody or SealedBody blob)
 * sent:  seq(u64) | flags(1, bit0 = sealed) | envLen(u32) | envelope | plainLen(u32) | MessageBody blob
 *        | [sealedLen(u32) | SealedBody blob]
 * ```
 *
 * Structure only: nothing here is verified. Lengths are checked before the allocation, trailing bytes are rejected.
 */
internal object MailFolderFileCodec {
    private const val FLAG_SEALED = 0x01
    private const val MAX_ENVELOPE = MailFrameCodec.MAX_ENVELOPE_SECTION_BYTES
    private const val MAX_BODY = MessageBodyCodec.MAX_BODY_BLOB_SIZE

    const val MAX_INBOX_PLAIN_BYTES: Int = 8 + 4 + MAX_ENVELOPE + 4 + MAX_BODY
    const val MAX_SENT_PLAIN_BYTES: Int = 8 + 1 + 4 + MAX_ENVELOPE + 4 + MAX_BODY + 4 + MAX_BODY

    fun encodeInbox(
        sequence: Long,
        envelopeBytes: ByteArray,
        bodyBytes: ByteArray,
    ): ByteArray {
        requireSizes(envelopeBytes, bodyBytes)
        val buffer = ByteBuffer.allocate(8 + 4 + envelopeBytes.size + 4 + bodyBytes.size)
        buffer.putLong(sequence)
        buffer.putSection(envelopeBytes)
        buffer.putSection(bodyBytes)
        return buffer.array()
    }

    fun decodeInbox(plain: ByteArray): RawInboxEntry =
        decoding(plain) { buffer ->
            val sequence = buffer.sequence()
            val envelope = buffer.section(MAX_ENVELOPE)
            val body = buffer.section(MAX_BODY)
            RawInboxEntry(sequence, envelope, body)
        }

    fun encodeSent(
        sequence: Long,
        envelopeBytes: ByteArray,
        plainBody: ByteArray,
        sealed: ByteArray?,
    ): ByteArray {
        requireSizes(envelopeBytes, plainBody)
        require(sealed == null || sealed.size in 1..MAX_BODY) { "sealed body size out of range" }
        val sealedSize = if (sealed == null) 0 else 4 + sealed.size
        val buffer = ByteBuffer.allocate(8 + 1 + 4 + envelopeBytes.size + 4 + plainBody.size + sealedSize)
        buffer.putLong(sequence)
        buffer.put(if (sealed == null) 0 else FLAG_SEALED.toByte())
        buffer.putSection(envelopeBytes)
        buffer.putSection(plainBody)
        if (sealed != null) buffer.putSection(sealed)
        return buffer.array()
    }

    fun decodeSent(plain: ByteArray): RawSentEntry =
        decoding(plain) { buffer ->
            val sequence = buffer.sequence()
            val flags = buffer.get().toInt()
            if (flags and FLAG_SEALED.inv() != 0) throw MalformedMailFolderFileException("unknown flags")
            val envelope = buffer.section(MAX_ENVELOPE)
            val body = buffer.section(MAX_BODY)
            val sealed = if (flags and FLAG_SEALED != 0) buffer.section(MAX_BODY) else null
            RawSentEntry(sequence, envelope, body, sealed)
        }

    private fun requireSizes(
        envelopeBytes: ByteArray,
        bodyBytes: ByteArray,
    ) {
        require(envelopeBytes.size in 1..MAX_ENVELOPE) { "envelope size out of range" }
        require(bodyBytes.size in 1..MAX_BODY) { "body size out of range" }
    }

    private fun <T> decoding(
        plain: ByteArray,
        read: (ByteBuffer) -> T,
    ): T {
        val buffer = ByteBuffer.wrap(plain)
        val result =
            try {
                read(buffer)
            } catch (_: java.nio.BufferUnderflowException) {
                throw MalformedMailFolderFileException("truncated")
            }
        if (buffer.hasRemaining()) throw MalformedMailFolderFileException("trailing bytes")
        return result
    }

    private fun ByteBuffer.sequence(): Long =
        long.also { if (it < 0) throw MalformedMailFolderFileException("negative sequence") }

    private fun ByteBuffer.putSection(bytes: ByteArray) {
        putInt(bytes.size)
        put(bytes)
    }

    private fun ByteBuffer.section(max: Int): ByteArray {
        val length = int
        if (length !in 1..max || length > remaining()) throw MalformedMailFolderFileException("bad length")
        return ByteArray(length).also { get(it) }
    }
}
