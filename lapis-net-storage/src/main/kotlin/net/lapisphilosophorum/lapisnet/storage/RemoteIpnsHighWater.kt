package net.lapisphilosophorum.lapisnet.storage

import io.github.oshai.kotlinlogging.KotlinLogging
import io.libp2p.core.PeerId
import java.security.SecureRandom
import java.time.Instant
import java.time.temporal.ChronoUnit
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

private val logger = KotlinLogging.logger {}

/**
 * Wave Q18: the newest validated IPNS record per publisher that a [NabuStorage] in [StorageNetworkMode.LOCAL_ONLY] saw
 * through its [RemoteContentSource]. It exists for one purpose: a single exit relay can serve an older, still valid
 * record, and without a remembered sequence the client cannot tell.
 *
 * The records themselves are held in memory only. With a [store] (wave Q18-E) the *mark* of each publisher - a keyed
 * tag of the name, the sequence and the expiry, never the record - survives a restart. At most [capacity] publishers,
 * least recently used dropped; an expired mark is removed on access and at load. An evicted or expired name loses its
 * protection. Marks only ever increase. Never logs or prints a name.
 */
internal class RemoteIpnsHighWater(
    private val capacity: Int = DEFAULT_CAPACITY,
    private val wallClock: () -> Instant,
    private val store: IpnsHighWaterStore? = null,
) {
    sealed interface Offer {
        /** The offered record won (or equals the persisted sequence after a restart). */
        class Accepted(
            val record: ValidatedIpnsRecord,
        ) : Offer

        /** A record held in this run is at least as new; it stays. */
        class Held(
            val record: ValidatedIpnsRecord,
        ) : Offer

        /** No record is held in this run and the offered one is older than the mark: rejected. */
        data object BelowPersistedMark : Offer

        /** [stopAndClear] ran: nothing can be checked any more, so nothing is accepted. */
        data object Closed : Offer
    }

    private class Entry(
        var sequence: Long,
        var notValidAfter: Instant,
        var record: ValidatedIpnsRecord?,
    )

    private val lock = Any()

    /** Serialises writes so that an older snapshot never replaces a newer one. Taken before [lock], never inside it. */
    private val saveLock = Any()
    private val entries =
        object : LinkedHashMap<IpnsNameTag, Entry>(16, 0.75f, true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<IpnsNameTag, Entry>): Boolean =
                size > capacity
        }

    /** Tag key when there is no store: random, per instance. */
    private val ephemeralKey: ByteArray? =
        if (store == null) ByteArray(32).also { SecureRandom().nextBytes(it) } else null
    private var dirty = false
    private var closed = false

    /** What [store] answered at construction; `null` without a store. */
    internal val loadOutcomeForTest: IpnsHighWaterLoad?

    init {
        require(capacity > 0) { "capacity must be positive" }
        loadOutcomeForTest = store?.let { load(it) }
    }

    private fun load(source: IpnsHighWaterStore): IpnsHighWaterLoad {
        val outcome =
            runCatching { source.load() }.getOrElse {
                logger.warn { "IPNS high-water marks could not be loaded (${it.javaClass.simpleName})" }
                IpnsHighWaterLoad.Foreign
            }
        when (outcome) {
            is IpnsHighWaterLoad.Loaded -> {
                val now = wallClock()
                synchronized(lock) {
                    for (mark in outcome.marks) {
                        val expiry =
                            runCatching { Instant.ofEpochSecond(mark.notValidAfterEpochSecond) }.getOrNull()
                                ?: continue
                        if (expiry.isBefore(now)) continue
                        entries[mark.tag] = Entry(mark.sequence, expiry, null)
                    }
                }
            }
            IpnsHighWaterLoad.Invalid ->
                logger.warn {
                    "IPNS high-water file failed authentication or is malformed (tampered, corrupt, or from another " +
                        "identity); starting without marks, it will be replaced"
                }
            IpnsHighWaterLoad.Foreign ->
                logger.warn {
                    "IPNS high-water file has an unknown format; left untouched, marks kept in memory only this run"
                }
            IpnsHighWaterLoad.Missing -> Unit
        }
        return outcome
    }

    /** The lowest sequence still acceptable for [publisher]: the mark, or `-1` without one. */
    fun minSequence(publisher: PeerId): Long =
        synchronized(lock) {
            if (closed) -1L else live(tagOf(publisher))?.sequence ?: -1L
        }

    /** The record of [publisher] held from this run; `null` when none or it expired. */
    fun current(publisher: PeerId): ValidatedIpnsRecord? =
        synchronized(lock) {
            if (closed) null else live(tagOf(publisher))?.record
        }

    /** Compares [record] with what is held for its publisher and remembers it if it wins. */
    fun offerResult(record: ValidatedIpnsRecord): Offer {
        val result =
            synchronized(lock) {
                if (closed) return@synchronized Offer.Closed
                val tag = tagOf(record.publisher)
                val entry = live(tag)
                val held = entry?.record
                when {
                    entry == null -> {
                        entries[tag] = Entry(record.sequence, markExpiry(record), record)
                        dirty = true
                        Offer.Accepted(record)
                    }
                    held == null && record.sequence < entry.sequence -> Offer.BelowPersistedMark
                    held == null || record.isNewerThan(held) -> {
                        entry.record = record
                        raise(entry, record)
                        Offer.Accepted(record)
                    }
                    else -> Offer.Held(held)
                }
            }
        flush()
        return result
    }

    /** [offerResult] for callers that always get a record back (tests of the in-run behaviour). */
    fun offer(record: ValidatedIpnsRecord): ValidatedIpnsRecord =
        when (val result = offerResult(record)) {
            is Offer.Accepted -> result.record
            is Offer.Held -> result.record
            Offer.BelowPersistedMark, Offer.Closed -> error("the offered record was rejected")
        }

    /** Writes a pending mark, forgets everything held in memory and closes the store. Idempotent. */
    fun stopAndClear() {
        synchronized(saveLock) {
            val pending =
                synchronized(lock) {
                    if (closed) return
                    closed = true
                    val snapshot = if (dirty) snapshot() else null
                    dirty = false
                    entries.clear()
                    snapshot
                }
            if (pending != null) write(pending)
            runCatching { store?.close() }
        }
    }

    /** Forgets the memory only; never deletes or rewrites the file. */
    fun clear() {
        synchronized(lock) {
            entries.clear()
            dirty = false
        }
    }

    internal fun sizeForTest(): Int = synchronized(lock) { entries.size }

    override fun toString(): String = "RemoteIpnsHighWater(capacity=$capacity)"

    /** The entry of [tag] after expiry: an expired record is dropped, an expired mark removes the entry. */
    private fun live(tag: IpnsNameTag): Entry? {
        val entry = entries[tag] ?: return null
        val now = wallClock()
        if (entry.record?.notValidAfter?.isBefore(now) == true) entry.record = null
        if (entry.record == null && entry.notValidAfter.isBefore(now)) {
            entries.remove(tag)
            return null
        }
        return entry
    }

    private fun markExpiry(record: ValidatedIpnsRecord): Instant = record.notValidAfter.truncatedTo(ChronoUnit.SECONDS)

    private fun raise(
        entry: Entry,
        record: ValidatedIpnsRecord,
    ) {
        val expiry = markExpiry(record)
        if (record.sequence > entry.sequence ||
            (record.sequence == entry.sequence && expiry.isAfter(entry.notValidAfter))
        ) {
            entry.sequence = record.sequence
            entry.notValidAfter = expiry
            dirty = true
        }
    }

    private fun tagOf(publisher: PeerId): IpnsNameTag {
        store?.let { return it.tagFor(publisher) }
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(checkNotNull(ephemeralKey), "HmacSHA256"))
        return IpnsNameTag(mac.doFinal(publisher.bytes))
    }

    /** Least recently used first (iterating does not change the access order). */
    private fun snapshot(): List<IpnsMark> =
        entries.entries.map { (tag, entry) -> IpnsMark(tag, entry.sequence, entry.notValidAfter.epochSecond) }

    private fun flush() {
        if (store == null) return
        // fast path: nothing was raised, so this lookup does not wait for a write of another one
        if (!synchronized(lock) { dirty }) return
        synchronized(saveLock) {
            val marks =
                synchronized(lock) {
                    if (!dirty || closed) return
                    dirty = false
                    snapshot()
                }
            write(marks)
        }
    }

    private fun write(marks: List<IpnsMark>) {
        val target = store ?: return
        try {
            target.save(marks)
        } catch (e: Exception) {
            synchronized(lock) { if (!closed) dirty = true }
            logger.warn {
                "IPNS high-water file could not be written (${e.javaClass.simpleName}); marks stay in memory"
            }
        }
    }

    companion object {
        const val DEFAULT_CAPACITY = 256
    }
}
