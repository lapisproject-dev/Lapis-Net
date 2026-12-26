package net.lapisphilosophorum.lapisnet.dm

import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
import java.time.Instant

/** How an outbound [DmHistoryEntry.Outbound] entry was actually delivered - mirrors
 * [DmSendOutcome], plus `UNDELIVERED` for the case neither transport worked - intended for a caller
 * that wants to still record the attempt rather than silently dropping it from history (e.g. a
 * future `lapis-net-browser` send route, not yet built this wave). Nothing in `lapis-net-dm` itself
 * produces this state today: [DmSessionManager.send]/`sendAuto` currently either succeed with
 * [SENT]/[QUEUED_FOR_PICKUP] or throw. */
enum class DmDeliveryState {
    SENT,
    QUEUED_FOR_PICKUP,
    UNDELIVERED,
}

/** One entry in a [DmStore] conversation - either an inbound [DmInboundMessage] or an outbound
 * message this node itself sent. **V0.8.6: carries [content] (a decoded [DmContent]), not a raw
 * [plaintext][DmContent] - unlike the V0.8.4 shape, which stored the raw [ByteArray] plaintext**,
 * so a future caller (e.g. a browser UI, not yet built this wave) can render body text and
 * attachment metadata without re-decoding. */
sealed class DmHistoryEntry {
    abstract val peer: Secp256k1PublicKey
    abstract val content: DmContent
    abstract val epochSecond: Long

    data class Inbound(
        override val peer: Secp256k1PublicKey,
        override val content: DmContent,
        override val epochSecond: Long,
        /** `true` iff [DmAcceptancePolicy.classifyDelivered] quarantined this message - see
         * [DmInboundMessage.quarantined]'s own doc comment. */
        val quarantined: Boolean = false,
    ) : DmHistoryEntry()

    data class Outbound(
        override val peer: Secp256k1PublicKey,
        override val content: DmContent,
        override val epochSecond: Long,
        val deliveryState: DmDeliveryState,
        /** V0.10.0-F1: which transport carried the message ([DmRoute.CIRCUIT] in anonymity mode). */
        val route: DmRoute = DmRoute.DIRECT,
    ) : DmHistoryEntry()
}

/**
 * Receives change notifications from [DmStore]. Implementations are called while the store's monitor is
 * held: they must not block, do I/O or take a lock that is ever held while calling into the store.
 */
interface DmHistorySink {
    /** The history of [peer] changed. */
    fun markDirty(peer: Secp256k1PublicKey)

    /** [peer] was evicted: there is no history of it any more. */
    fun markRemoved(peer: Secp256k1PublicKey)

    /** The month index an entry recorded now is stored under; must not block. */
    fun storageMonth(): Int = UNTRACKED_MONTH
}

/** The month of an entry whose storage month is not known (no sink, or restored without months). */
internal const val UNTRACKED_MONTH: Int = Int.MIN_VALUE

/**
 * Bounded, per-peer conversation history. Bounded on THREE axes: entries per peer
 * ([DmStore.MAX_HISTORY_PER_PEER]), encoded bytes per peer ([DmStore.MAX_HISTORY_BYTES_PER_PEER], oldest
 * entries go first, the newest one is always kept) and the number of distinct peers tracked at all
 * ([DmStore.MAX_TRACKED_PEERS], LRU-evicted) - see [historyByPeer]'s own doc comment for the latter.
 *
 * The class itself does no I/O. Persistence is optional: [attachSink] reports changes (the encrypted
 * [EncryptedFileDmHistoryStore] is the sink of `lapis-net-browser`) and [restore] loads what was saved.
 * [DmAcceptedContacts]' accept decisions are persisted separately, by [EncryptedFileDmAcceptedContactsStore]; the
 * quarantine flag of a restored history entry is evaluated live against them.
 *
 * Historical note: from V0.8.4 up to v0.15.0 this class persisted nothing (a deliberate scope cut, because
 * that wave had no review budget for a third at-rest encryption scheme).
 *
 * Not wired to [DmSessionManager] automatically - a caller populates it explicitly, e.g.
 * `dmSessionManager.addInboundListener { message -> dmStore.recordInbound(message) }` and its own
 * call to `dmStore.recordOutbound(...)` alongside every send.
 */
class DmStore(
    internal val maxHistoryPerPeer: Int = MAX_HISTORY_PER_PEER,
    internal val maxTrackedPeers: Int = MAX_TRACKED_PEERS,
    internal val maxHistoryBytesPerPeer: Long = MAX_HISTORY_BYTES_PER_PEER,
) {
    private class PeerHistory {
        val entries = ArrayDeque<DmHistoryEntry>()
        private val sizes = ArrayDeque<Long>()

        /** The storage month of every entry, never decreasing. */
        val months = ArrayDeque<Int>()
        var bytes = 0L
            private set
        private var outbound = 0

        /** `true` iff this node itself has sent something in this conversation. */
        val engaged: Boolean get() = outbound > 0

        fun add(
            entry: DmHistoryEntry,
            month: Int,
            maxEntries: Int,
            maxBytes: Long,
        ) {
            val size = DmHistoryFileCodec.entrySize(entry.content).toLong()
            entries.addLast(entry)
            sizes.addLast(size)
            months.addLast(maxOf(month, months.lastOrNull() ?: UNTRACKED_MONTH))
            bytes += size
            if (entry is DmHistoryEntry.Outbound) outbound++
            // the newest entry is always kept
            while (entries.size > 1 && (entries.size > maxEntries || bytes > maxBytes)) {
                if (entries.removeFirst() is DmHistoryEntry.Outbound) outbound--
                bytes -= sizes.removeFirst()
                months.removeFirst()
            }
        }

        /** Drops the entries of the tracked months up to [month]; returns how many. */
        fun expireThrough(month: Int): Int {
            var removed = 0
            var index = 0
            while (index < entries.size) {
                val stored = months[index]
                if (stored != UNTRACKED_MONTH && stored <= month) {
                    if (entries.removeAt(index) is DmHistoryEntry.Outbound) outbound--
                    bytes -= sizes.removeAt(index)
                    months.removeAt(index)
                    removed++
                } else {
                    index++
                }
            }
            return removed
        }
    }

    private var evicted: Secp256k1PublicKey? = null

    /** Bounds history per peer via [maxHistoryPerPeer] and [maxHistoryBytesPerPeer] - this bounds the NUMBER
     * of distinct peers tracked, via LRU eviction once [maxTrackedPeers] is exceeded, mirroring
     * [DmSessionManager.liveSessionCache]'s identical access-ordered `removeEldestEntry` pattern.
     *
     * **Access-ordered - [peers] must NOT return this map's own iteration order.** A plain
     * `LinkedHashMap(accessOrder = true)`'s iteration order tracks the most-recently-ACCESSED key,
     * not the most-recently-ACTIVE conversation, and [historyFor] itself is a read that reorders
     * this map - so [peers] sorts explicitly by each peer's [lastEntryFor] epoch instead of trusting
     * map order (see [peers]' own doc comment). */
    private val historyByPeer =
        object : LinkedHashMap<Secp256k1PublicKey, PeerHistory>(16, 0.75f, true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<Secp256k1PublicKey, PeerHistory>): Boolean {
                if (size <= maxTrackedPeers) return false
                evicted = eldest.key
                return true
            }
        }

    /** The same histories as [historyByPeer], for reads that must not change the LRU order. */
    private val untouched = HashMap<Secp256k1PublicKey, PeerHistory>()

    @Volatile
    private var sink: DmHistorySink? = null

    /** Attaches the one change listener. */
    @Synchronized
    fun attachSink(sink: DmHistorySink) {
        check(this.sink == null) { "a sink is already attached" }
        this.sink = sink
    }

    /**
     * Loads saved histories into an empty store, before anything is recorded. Each list is one peer's history,
     * oldest first. The caps apply; the sink is not called. Peers are inserted least recently active first, so
     * the LRU order matches activity.
     */
    @Synchronized
    fun restore(histories: List<List<DmHistoryEntry>>) =
        restoreSegmented(histories.map { entries -> entries.map { UNTRACKED_MONTH to it } })

    /** [restore] with the storage month of every entry. */
    @Synchronized
    internal fun restoreSegmented(histories: List<List<Pair<Int, DmHistoryEntry>>>) {
        check(untouched.isEmpty()) { "restore() must run on an empty store" }
        histories
            .filter { it.isNotEmpty() }
            .sortedBy { it.last().second.epochSecond }
            .forEach { entries ->
                val history = historyOf(entries.first().second.peer)
                entries.forEach { (month, entry) ->
                    history.add(entry, month, maxHistoryPerPeer, maxHistoryBytesPerPeer)
                }
                evicted = null
            }
    }

    /** [snapshotWithoutTouch] with the storage month of every entry. */
    @Synchronized
    internal fun snapshotByMonthWithoutTouch(peer: Secp256k1PublicKey): List<Pair<Int, DmHistoryEntry>>? =
        untouched[peer]?.let { history -> history.months.zip(history.entries) }

    /** Every storage month an entry is held for. */
    @Synchronized
    internal fun trackedMonths(): Set<Int> =
        untouched.values.flatMapTo(HashSet()) { it.months }.apply { remove(UNTRACKED_MONTH) }

    internal class ExpiryCount(
        val entries: Int,
        val peers: Int,
    )

    /** Removes everything stored in [month] or before; a conversation left empty is forgotten. */
    @Synchronized
    internal fun expireThrough(month: Int): ExpiryCount {
        var entries = 0
        var peers = 0
        val iterator = untouched.entries.iterator()
        while (iterator.hasNext()) {
            val (peer, history) = iterator.next()
            val removed = history.expireThrough(month)
            if (removed == 0) continue
            entries += removed
            peers++
            if (history.entries.isEmpty()) {
                iterator.remove()
                historyByPeer.remove(peer)
                sink?.markRemoved(peer)
            } else {
                sink?.markDirty(peer)
            }
        }
        return ExpiryCount(entries, peers)
    }

    @Synchronized
    fun recordInbound(message: DmInboundMessage) {
        record(
            DmHistoryEntry.Inbound(message.sender, message.content, message.receivedAtEpochSecond, message.quarantined),
        )
    }

    @Synchronized
    fun recordOutbound(
        peer: Secp256k1PublicKey,
        content: DmContent,
        deliveryState: DmDeliveryState,
        epochSecond: Long = Instant.now().epochSecond,
        route: DmRoute = DmRoute.DIRECT,
    ) {
        record(DmHistoryEntry.Outbound(peer, content, epochSecond, deliveryState, route))
    }

    private fun record(entry: DmHistoryEntry) {
        val history = historyOf(entry.peer)
        evicted?.let { sink?.markRemoved(it) }
        evicted = null
        val month = sink?.storageMonth() ?: UNTRACKED_MONTH
        history.add(entry, month, maxHistoryPerPeer, maxHistoryBytesPerPeer)
        sink?.markDirty(entry.peer)
    }

    /** The history of [peer], created if missing; [evicted] then names the peer that had to go, if any. */
    private fun historyOf(peer: Secp256k1PublicKey): PeerHistory {
        historyByPeer[peer]?.let { return it }
        val created = PeerHistory()
        untouched[peer] = created
        historyByPeer[peer] = created
        evicted?.let { untouched.remove(it) }
        return created
    }

    /** Oldest-first snapshot of the history recorded for [peer] so far. */
    @Synchronized
    fun historyFor(peer: Secp256k1PublicKey): List<DmHistoryEntry> =
        historyByPeer[peer]?.entries?.toList() ?: emptyList()

    /** [historyFor] without touching the LRU order; `null` if [peer] is not tracked. */
    @Synchronized
    internal fun snapshotWithoutTouch(peer: Secp256k1PublicKey): List<DmHistoryEntry>? =
        untouched[peer]?.entries?.toList()

    /** The encoded size and kind of [peer]'s history, without touching the LRU order; `null` if not tracked. */
    @Synchronized
    internal fun weightWithoutTouch(peer: Secp256k1PublicKey): ConversationWeight? =
        untouched[peer]?.let { ConversationWeight(it.bytes, it.engaged) }

    internal class ConversationWeight(
        val bytes: Long,
        val engaged: Boolean,
    )

    /** Every peer with at least one history entry, sorted by [lastEntryFor]'s own
     * [DmHistoryEntry.epochSecond] DESCENDING (most recently active conversation first) -
     * **deliberately NOT [historyByPeer]'s own map-iteration order**, which tracks access recency,
     * not conversation activity, and would otherwise reshuffle on every [historyFor] read. */
    @Synchronized
    fun peers(): List<Secp256k1PublicKey> =
        historyByPeer.keys
            .sortedByDescending { peer -> historyByPeer[peer]?.entries?.lastOrNull()?.epochSecond ?: Long.MIN_VALUE }

    /** The most recent entry recorded for [peer], or `null` if none exists. */
    @Synchronized
    fun lastEntryFor(peer: Secp256k1PublicKey): DmHistoryEntry? = historyByPeer[peer]?.entries?.lastOrNull()

    companion object {
        /** Generous, provisional magnitude - not derived from pilot data, same framing as this
         * codebase's every other numeric cap. */
        const val MAX_HISTORY_PER_PEER = 500

        /** Byte budget of one conversation, counted as encoded entry sizes. Provisional magnitude. */
        const val MAX_HISTORY_BYTES_PER_PEER = 4L * 1024 * 1024

        /** Generous headroom, provisional magnitude - not derived from pilot data, same framing as
         * [MAX_HISTORY_PER_PEER] and every sibling numeric cap in this codebase (e.g.
         * `PeerRecordIndex.MAX_TRACKED_RECORDS`). Bounds the number of distinct peers [DmStore] keeps
         * conversation history for at once - see [historyByPeer]'s own doc comment. */
        const val MAX_TRACKED_PEERS = 4_096
    }
}
