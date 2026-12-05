package net.lapisphilosophorum.lapisnet.storage

import io.libp2p.core.PeerId
import java.io.IOException

/** File name of the persisted IPNS high-water mark inside the `onion` directory of a node's data directory (Q18-E). */
const val IPNS_HIGH_WATER_FILE: String = "ipns-high-water.bin"

/** Length of an [IpnsNameTag] in bytes. */
private const val TAG_BYTES = 32

/**
 * Persistence of the Q18 high-water marks (wave Q18-E). Only a keyed tag of the publisher, the sequence and the expiry
 * are ever handed to it, never a record or a name. Implementations never log names, tags, keys or identities.
 */
interface IpnsHighWaterStore : AutoCloseable {
    /** Keyed MAC of a publisher; 32 bytes; deterministic per store key. */
    fun tagFor(publisher: PeerId): IpnsNameTag

    fun load(): IpnsHighWaterLoad

    /** Replaces the stored contents with [marks] (least recently used first). No-op after close or on a foreign file. */
    @Throws(IOException::class)
    fun save(marks: List<IpnsMark>)

    override fun close()
}

/** Opaque 32-byte tag of an IPNS name. Never printed. */
class IpnsNameTag(
    bytes: ByteArray,
) {
    private val stored: ByteArray = bytes.copyOf()

    init {
        require(stored.size == TAG_BYTES) { "a name tag has $TAG_BYTES bytes" }
    }

    /** A copy of the tag bytes. */
    val bytes: ByteArray get() = stored.copyOf()

    override fun equals(other: Any?): Boolean = other is IpnsNameTag && stored.contentEquals(other.stored)

    override fun hashCode(): Int = stored.contentHashCode()

    override fun toString(): String = "IpnsNameTag(<redacted>)"
}

/** The persisted high-water mark of one publisher. */
class IpnsMark(
    val tag: IpnsNameTag,
    val sequence: Long,
    val notValidAfterEpochSecond: Long,
) {
    override fun equals(other: Any?): Boolean =
        other is IpnsMark &&
            tag == other.tag &&
            sequence == other.sequence &&
            notValidAfterEpochSecond == other.notValidAfterEpochSecond

    override fun hashCode(): Int =
        31 * (31 * tag.hashCode() + sequence.hashCode()) + notValidAfterEpochSecond.hashCode()

    override fun toString(): String = "IpnsMark(<redacted>)"
}

/** Outcome of [IpnsHighWaterStore.load]. */
sealed interface IpnsHighWaterLoad {
    data object Missing : IpnsHighWaterLoad

    class Loaded(
        val marks: List<IpnsMark>,
    ) : IpnsHighWaterLoad {
        override fun toString(): String = "Loaded(count=${marks.size})"
    }

    /** Authentication failure (tampered, corrupt, other identity), wrong size or content: replaced at the next save. */
    data object Invalid : IpnsHighWaterLoad

    /**
     * Unknown version, not a regular file (also a symlink), oversized or unreadable: never decrypted and never
     * overwritten by this instance.
     */
    data object Foreign : IpnsHighWaterLoad
}
