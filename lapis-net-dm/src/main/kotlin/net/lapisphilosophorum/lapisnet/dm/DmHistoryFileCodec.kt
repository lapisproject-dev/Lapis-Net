package net.lapisphilosophorum.lapisnet.dm

import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
import java.nio.ByteBuffer
import java.security.MessageDigest

/** A DM history plaintext is structurally invalid. The message never contains any content. */
internal class MalformedDmHistoryException(
    message: String,
) : RuntimeException(message)

internal class DecodedPeerHistory(
    val peer: Secp256k1PublicKey,
    val entries: List<DmHistoryEntry>,
)

/**
 * The plaintext of one conversation file of [EncryptedFileDmHistoryStore], big-endian:
 * ```
 * peerKey(33) | count(u16) | entry*count
 * entry = kind(1: 0=inbound, 1=outbound) | epochSecond(i64) | flags(1: bit0 quarantined, rest zero)
 *         | deliveryState(1, 0xFF for inbound) | route(1, 0xFF for inbound)
 *         | contentLen(u32) | DmContentCodec.encode(content)
 * ```
 * The state and route bytes are explicit values, never enum ordinals. The content is re-validated by
 * [DmContentCodec.decode]; lowering one of its limits later makes old files unreadable (they are then set aside).
 */
internal object DmHistoryFileCodec {
    private const val PEER_KEY_BYTES = 33
    private const val KIND_INBOUND: Byte = 0
    private const val KIND_OUTBOUND: Byte = 1
    private const val FLAG_QUARANTINED = 0x01
    private const val NOT_APPLICABLE: Byte = -1
    private const val ENTRY_HEADER_BYTES = 1 + 8 + 1 + 1 + 1 + 4
    const val PLAIN_HEADER_BYTES = PEER_KEY_BYTES + 2
    const val MAX_ENTRY_BYTES = ENTRY_HEADER_BYTES + DmContentCodec.MAX_CONTENT_BYTES

    private val stateBytes: Map<DmDeliveryState, Byte> =
        mapOf(
            DmDeliveryState.SENT to 1.toByte(),
            DmDeliveryState.QUEUED_FOR_PICKUP to 2.toByte(),
            DmDeliveryState.UNDELIVERED to 3.toByte(),
        )
    private val routeBytes: Map<DmRoute, Byte> = mapOf(DmRoute.DIRECT to 1.toByte(), DmRoute.CIRCUIT to 2.toByte())
    private val states = stateBytes.entries.associate { it.value to it.key }
    private val routes = routeBytes.entries.associate { it.value to it.key }

    /** The bytes one entry with [content] takes, computed without encoding it. */
    fun entrySize(content: DmContent): Int {
        // magic(4) version(1) kind(1) flags(1) bodyLen(2)
        var size = ENTRY_HEADER_BYTES + 9 + content.body.toByteArray(Charsets.UTF_8).size
        if (content.attachments.isNotEmpty()) {
            size += 2
            content.attachments.forEach {
                size += 2 + it.cid.toBytes().size + 2 + it.name.toByteArray(Charsets.UTF_8).size +
                    2 + it.mime.toByteArray(Charsets.UTF_8).size + 8 + DmContentCodec.ATTACHMENT_KEY_SIZE
            }
        }
        content.firstContactDeposit?.let {
            size += DmFirstContactDeposit.PREIMAGE_SIZE + DmFirstContactDeposit.PAYMENT_HASH_SIZE + 8 + 2 +
                it.signedInvoice.toByteArray(Charsets.US_ASCII).size
        }
        return size
    }

    fun encodePlain(
        peer: Secp256k1PublicKey,
        entries: List<DmHistoryEntry>,
    ): ByteArray {
        require(entries.size <= 0xFFFF) { "too many entries" }
        val contents = entries.map { DmContentCodec.encode(it.content) }
        val buffer = ByteBuffer.allocate(PLAIN_HEADER_BYTES + contents.sumOf { ENTRY_HEADER_BYTES + it.size })
        buffer.put(peer.bytes)
        buffer.putShort(entries.size.toShort())
        entries.forEachIndexed { index, entry ->
            val outbound = entry as? DmHistoryEntry.Outbound
            val quarantined = entry is DmHistoryEntry.Inbound && entry.quarantined
            buffer.put(if (outbound == null) KIND_INBOUND else KIND_OUTBOUND)
            buffer.putLong(entry.epochSecond.coerceAtLeast(0))
            buffer.put(if (quarantined) FLAG_QUARANTINED.toByte() else 0)
            buffer.put(outbound?.let { stateBytes.getValue(it.deliveryState) } ?: NOT_APPLICABLE)
            buffer.put(outbound?.let { routeBytes.getValue(it.route) } ?: NOT_APPLICABLE)
            buffer.putInt(contents[index].size)
            buffer.put(contents[index])
            contents[index].fill(0)
        }
        return buffer.array()
    }

    /**
     * Parses [bytes]; [expectedTag] is the tag of the file name, which the peer key inside must hash to via
     * [tagOf].
     *
     * @throws MalformedDmHistoryException if anything is off.
     */
    fun decodePlain(
        bytes: ByteArray,
        expectedTag: ByteArray,
        tagOf: (Secp256k1PublicKey) -> ByteArray,
        maxEntries: Int,
    ): DecodedPeerHistory {
        val buffer = ByteBuffer.wrap(bytes)
        if (buffer.remaining() < PLAIN_HEADER_BYTES) throw MalformedDmHistoryException("truncated header")
        val peerBytes = ByteArray(PEER_KEY_BYTES).also { buffer.get(it) }
        val peer =
            try {
                Secp256k1PublicKey(peerBytes)
            } catch (_: IllegalArgumentException) {
                throw MalformedDmHistoryException("invalid peer key")
            }
        if (!MessageDigest.isEqual(tagOf(peer), expectedTag)) throw MalformedDmHistoryException("peer mismatch")
        val count = buffer.getShort().toInt() and 0xFFFF
        if (count < 1 || count > maxEntries) throw MalformedDmHistoryException("invalid entry count")
        val entries = ArrayList<DmHistoryEntry>(count)
        repeat(count) { entries += decodeEntry(buffer, peer) }
        if (buffer.hasRemaining()) throw MalformedDmHistoryException("trailing bytes")
        return DecodedPeerHistory(peer, entries)
    }

    private fun decodeEntry(
        buffer: ByteBuffer,
        peer: Secp256k1PublicKey,
    ): DmHistoryEntry {
        if (buffer.remaining() < ENTRY_HEADER_BYTES) throw MalformedDmHistoryException("truncated entry")
        val kind = buffer.get()
        val epochSecond = buffer.getLong()
        val flags = buffer.get().toInt()
        val state = buffer.get()
        val route = buffer.get()
        val length = buffer.getInt()
        if (kind != KIND_INBOUND && kind != KIND_OUTBOUND) throw MalformedDmHistoryException("unknown entry kind")
        if (epochSecond < 0) throw MalformedDmHistoryException("negative time")
        val allowedFlags = if (kind == KIND_INBOUND) FLAG_QUARANTINED else 0
        if (flags and allowedFlags.inv() != 0) throw MalformedDmHistoryException("unknown flags")
        if (length < 1 || length > DmContentCodec.MAX_CONTENT_BYTES || length > buffer.remaining()) {
            throw MalformedDmHistoryException("invalid content length")
        }
        val encoded = ByteArray(length).also { buffer.get(it) }
        val content =
            try {
                DmContentCodec.decode(encoded)
            } catch (_: MalformedDmContentException) {
                throw MalformedDmHistoryException("invalid content")
            } finally {
                encoded.fill(0)
            }
        if (kind == KIND_INBOUND) {
            if (state != NOT_APPLICABLE || route != NOT_APPLICABLE) {
                throw MalformedDmHistoryException("delivery fields on an inbound entry")
            }
            return DmHistoryEntry.Inbound(peer, content, epochSecond, flags and FLAG_QUARANTINED != 0)
        }
        return DmHistoryEntry.Outbound(
            peer,
            content,
            epochSecond,
            states[state] ?: throw MalformedDmHistoryException("unknown delivery state"),
            routes[route] ?: throw MalformedDmHistoryException("unknown route"),
        )
    }
}
