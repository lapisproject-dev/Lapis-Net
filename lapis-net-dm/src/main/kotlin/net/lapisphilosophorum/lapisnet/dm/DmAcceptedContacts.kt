package net.lapisphilosophorum.lapisnet.dm

import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey

/**
 * Receives the changes of a [DmAcceptedContacts]. Called WITHOUT the contacts' monitor held, from whatever thread made
 * the change (possibly under a caller's own lock, e.g. the per-peer lock of [DmSessionManager]): it must not block, do
 * I/O or take other locks.
 */
interface DmAcceptedContactsSink {
    /** The set changed: a peer was added, removed or evicted. [urgent] = a removal (write soon). */
    fun contactsChanged(urgent: Boolean)
}

/**
 * Bounded set of peers this node considers a known contact for [DmAcceptancePolicy]
 * purposes - V0.8.6. A peer becomes "accepted" either because a caller explicitly calls [accept]
 * (the hook of the DM view's "Accept" button, `POST /api/dm/{peerHex}/accept`), OR because this node itself sent that peer a message - [DmSessionManager] calls
 * [accept] on every outbound send when it is constructed with a non-null accepted-contacts instance
 * (see [DmSessionManager.attach]'s own `acceptedContacts` parameter) - in both cases, a deliberate
 * local decision, never inferred from protocol state alone (see [DmAcceptancePolicy]'s own doc
 * comment for why an existing ratchet session is deliberately NOT treated as evidence of
 * acceptance).
 *
 * [remove] is reached through `POST /api/dm/{peerHex}/remove` ("Remove contact" in the DM view). It only deletes the
 * entry: history, sessions and replay buffers stay, and the next user-initiated send brings the peer back. An automatic
 * re-send after a rejection ([DmSessionManager]'s `marksAcceptance = false`) never promotes a peer.
 *
 * Persisted by [EncryptedFileDmAcceptedContactsStore] when one is attached ([attachSink]); up to v0.15.0 this set
 * lived in memory only. A peer that is restored from disk bypasses the acceptance gates, so the only source of a
 * restored contact is this node's own authenticated file - never the DM history, never the network. See
 * `docs/roadmap.adoc`'s V0.8.6 section.
 */
class DmAcceptedContacts(
    val maxTracked: Int = MAX_TRACKED_ACCEPTED_CONTACTS,
) {
    /** Monotonic change counters for the writer: [structural] counts additions, removals and evictions, [order]
     * every change of the recency order (including those of [accept] on a known peer and of [isAccepted] hits). */
    data class Versions(
        val structural: Long,
        val order: Long,
    )

    private val lock = Any()
    private var sink: DmAcceptedContactsSink? = null
    private var structural = 0L
    private var order = 0L

    private val accepted =
        object : LinkedHashMap<Secp256k1PublicKey, Boolean>(16, 0.75f, true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<Secp256k1PublicKey, Boolean>): Boolean =
                size > maxTracked
        }

    init {
        require(maxTracked >= 1) { "maxTracked must be positive" }
    }

    /** Adds [peer] (or refreshes its recency). A new peer is reported to the sink, a known one is not. */
    fun accept(peer: Secp256k1PublicKey) {
        val target: DmAcceptedContactsSink?
        val added: Boolean
        synchronized(lock) {
            added = accepted.put(peer, true) == null
            if (added) structural++ else order++
            target = sink
        }
        if (added) target?.contactsChanged(false)
    }

    /** Removes [peer]; `true` if it was present, in which case the sink is told (urgent). */
    fun remove(peer: Secp256k1PublicKey): Boolean {
        val target: DmAcceptedContactsSink?
        synchronized(lock) {
            if (accepted.remove(peer) == null) return false
            structural++
            target = sink
        }
        target?.contactsChanged(true)
        return true
    }

    /** **Deliberately `get(peer) != null`, NOT `containsKey(peer)`** (V0.8.6 hardening-pass
     * finding): [accepted] is access-ordered (`LinkedHashMap(16, 0.75f, true)`) for LRU eviction,
     * but `LinkedHashMap.containsKey` does NOT call `afterNodeAccess` the way `get` does - only
     * `get` refreshes an entry's recency. Using `containsKey` here would mean this class's LRU
     * order is driven ENTIRELY by [accept] calls, never by actual read traffic through
     * [isAccepted]: a peer the user explicitly accepted once, and who the local node otherwise
     * only ever *receives from* (never sends to, so [accept] never re-fires for them - see this
     * class's own class doc comment), would silently fall out of [accepted] after
     * [maxTracked] unrelated `accept()` calls even though every one of their messages kept probing
     * [isAccepted] and finding them accepted. `get` fixes this: every successful lookup counts as
     * fresh use and refreshes the entry's position, exactly like [VeritasPathCache]'s identical
     * `cache[key]` (not `containsKey`) read. */
    fun isAccepted(peer: Secp256k1PublicKey): Boolean =
        synchronized(lock) {
            val hit = accepted[peer] != null
            if (hit) order++
            hit
        }

    /** The accepted peers, least recently used first (V0.9.15: the contact list the DHT catch-up walks). Does not
     * refresh anybody's recency. */
    fun snapshot(): List<Secp256k1PublicKey> = synchronized(lock) { accepted.keys.toList() }

    /** [snapshot] and the matching [Versions], atomically. */
    internal fun snapshotWithVersions(): Pair<List<Secp256k1PublicKey>, Versions> =
        synchronized(lock) { accepted.keys.toList() to Versions(structural, order) }

    fun versions(): Versions = synchronized(lock) { Versions(structural, order) }

    /**
     * Loads [peers] (least recently used first) into this still empty set, keeping the newest [maxTracked]. Only
     * before a sink is attached; reports nothing.
     */
    fun restore(peers: List<Secp256k1PublicKey>) {
        synchronized(lock) {
            check(accepted.isEmpty()) { "restore() needs an empty set" }
            check(sink == null) { "restore() must run before a sink is attached" }
            peers.takeLast(maxTracked).forEach { accepted[it] = true }
        }
    }

    /** Starts reporting changes to [sink]; once. */
    fun attachSink(sink: DmAcceptedContactsSink) {
        synchronized(lock) {
            check(this.sink == null) { "a sink is already attached" }
            this.sink = sink
        }
    }

    companion object {
        /** Generous headroom, provisional magnitude - same "not derived from pilot data" framing as
         * every sibling numeric cap in this codebase. */
        const val MAX_TRACKED_ACCEPTED_CONTACTS = 4_096
    }
}
