package net.lapisphilosophorum.lapisnet.virtus

import io.libp2p.core.PeerId

/**
 * Admission budget for on-chain LTR records that arrive by gossip and are not yet proven on the chain.
 *
 * Creating such a record costs nothing (no payment has to exist), so without a limit every connected peer could
 * flood the index and the verifier's queue. This limiter takes two token buckets per arrival, a global one and one
 * for the forwarding peer, and admits a record only if **both** have a token; nothing is spent otherwise, so a peer
 * that is refused costs the others no global token. Records that are not admitted are ignored by
 * [LtrGossip.onGossipMessage] (not stored, not indexed, not forwarded) without punishing the peer.
 *
 * Numbers (derivation in [OnChainProofVerifier] and `docs/architecture.adoc`): one verification job needs at most
 * about five Electrum calls, the verifier serves roughly one job every 5 s and reaches the sweep share at least every
 * third job. With a global intake of [DEFAULT_GLOBAL_PER_MINUTE] per minute an unproven record stays in the index
 * longer than the verifier needs to work its way to a real one that arrived late.
 *
 * Only the forwarding peer's id is used as a key, in memory only, never logged. At most [maxTrackedPeers] peers are
 * tracked (least recently used dropped first), so the structure is bounded.
 */
internal class OnChainIntakeLimiter(
    private val perPeerPerMinute: Double = DEFAULT_PER_PEER_PER_MINUTE,
    private val perPeerBurst: Int = DEFAULT_PER_PEER_BURST,
    globalPerMinute: Double = DEFAULT_GLOBAL_PER_MINUTE,
    globalBurst: Int = DEFAULT_GLOBAL_BURST,
    private val maxTrackedPeers: Int = MAX_TRACKED_PEERS,
    private val clockMillis: () -> Long = System::currentTimeMillis,
) {
    private class Bucket(
        private val capacity: Int,
        private val perSecond: Double,
        now: Long,
    ) {
        private var tokens = capacity.toDouble()
        private var last = now

        fun refill(now: Long) {
            tokens = minOf(capacity.toDouble(), tokens + maxOf(0L, now - last) / 1000.0 * perSecond)
            last = now
        }

        fun has(): Boolean = tokens >= 1.0

        fun take() {
            tokens -= 1.0
        }
    }

    private val global = Bucket(globalBurst, globalPerMinute / 60.0, clockMillis())
    private val peers =
        object : LinkedHashMap<PeerId, Bucket>(16, 0.75f, true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<PeerId, Bucket>): Boolean =
                size > maxTrackedPeers
        }
    private var refused = 0L

    init {
        require(maxTrackedPeers >= 1) { "maxTrackedPeers must be at least 1" }
    }

    /** `true` and spends one token of each bucket, or `false` and spends nothing. */
    @Synchronized
    fun tryAdmit(from: PeerId): Boolean {
        val now = clockMillis()
        global.refill(now)
        val peer = peers.getOrPut(from) { Bucket(perPeerBurst, perPeerPerMinute / 60.0, now) }
        peer.refill(now)
        if (!global.has() || !peer.has()) {
            refused++
            return false
        }
        global.take()
        peer.take()
        return true
    }

    /** How many arrivals were refused so far; an aggregate, no peer is identifiable from it. */
    @Synchronized
    fun refusedCount(): Long = refused

    internal companion object {
        /** Global intake of unproven on-chain records: 3 per minute, about 4 300 per day. */
        const val DEFAULT_GLOBAL_PER_MINUTE = 3.0
        const val DEFAULT_GLOBAL_BURST = 20

        /** Per forwarding peer: one per minute. */
        const val DEFAULT_PER_PEER_PER_MINUTE = 1.0
        const val DEFAULT_PER_PEER_BURST = 4
        const val MAX_TRACKED_PEERS = 1_024
    }
}
