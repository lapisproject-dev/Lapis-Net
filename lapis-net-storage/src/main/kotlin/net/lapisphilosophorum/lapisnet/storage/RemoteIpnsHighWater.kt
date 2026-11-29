package net.lapisphilosophorum.lapisnet.storage

import io.libp2p.core.PeerId
import java.time.Instant

/**
 * Wave Q18: the newest validated IPNS record per publisher that a [NabuStorage] in [StorageNetworkMode.LOCAL_ONLY] saw
 * through its [RemoteContentSource]. It exists for one purpose: a single exit relay can serve an older, still valid
 * record, and without a remembered sequence the client cannot tell. Memory only, never persisted (a file would be a list
 * of looked-up contacts); at most [capacity] publishers, least recently used dropped; an expired record is removed on
 * access. Never logs or prints a name.
 */
internal class RemoteIpnsHighWater(
    private val capacity: Int = 256,
    private val wallClock: () -> Instant,
) {
    init {
        require(capacity > 0) { "capacity must be positive" }
    }

    private val lock = Any()
    private val records =
        object : LinkedHashMap<PeerId, ValidatedIpnsRecord>(16, 0.75f, true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<PeerId, ValidatedIpnsRecord>): Boolean =
                size > capacity
        }

    /** The remembered record of [publisher]; `null` when none or it expired (then it is removed). */
    fun current(publisher: PeerId): ValidatedIpnsRecord? =
        synchronized(lock) {
            val r = records[publisher] ?: return@synchronized null
            if (r.notValidAfter.isBefore(wallClock())) {
                records.remove(publisher)
                null
            } else {
                r
            }
        }

    /** Remembers [record] if it is newer than the held one; returns the winner (the same instance as [record] iff it won). */
    fun offer(record: ValidatedIpnsRecord): ValidatedIpnsRecord =
        synchronized(lock) {
            val held = current(record.publisher)
            if (held == null || record.isNewerThan(held)) {
                records[record.publisher] = record
                record
            } else {
                held
            }
        }

    fun clear() {
        synchronized(lock) { records.clear() }
    }

    internal fun sizeForTest(): Int = synchronized(lock) { records.size }

    override fun toString(): String = "RemoteIpnsHighWater(capacity=$capacity)"
}
