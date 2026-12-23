package net.lapisphilosophorum.lapisnet.virtus

import io.libp2p.core.PeerId
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey

/** Result of [OnChainIntakeLimiter.tryAdmit]. */
internal enum class IntakeAdmission { ADMITTED_OPEN, ADMITTED_RESERVED, REFUSED_PEER, REFUSED_OPEN, REFUSED_RESERVED }

/** Refusal counters per class; aggregates only, nothing here identifies a peer or a payer. */
internal data class IntakeRefusals(
    val peer: Long,
    val open: Long,
    val reserved: Long,
) {
    val total: Long get() = peer + open + reserved
}

/**
 * Admission budget for on-chain LTR records that arrive by gossip and are not yet proven on the chain.
 *
 * Creating such a record costs nothing (no payment has to exist), so without a limit every connected peer could
 * flood the index and the verifier's queue. The node-wide budget is split in two shares:
 *
 *  - an **open** share that every arrival may use, and
 *  - a **reserved** share that only a record whose signing payer is in good standing at this node (see
 *    [OnChainIntakeStanding]) may use, additionally limited per payer to a quarter of the reserved rate, so that attackers without standing can never
 *    take the reserve however many connections, publisher keys or fresh identities they use, and a single payer with
 *    standing cannot keep it empty either (after its burst it takes at most every fourth refill).
 *
 * Every arrival is also limited per publisher key ([perPeer]). Note that this key is the `from` field of the signed
 * GossipSub message, that is the publisher of the message, not the mesh neighbour that forwarded it, and a fresh
 * publisher key costs nothing: the per-publisher bucket limits one key, not an attacker. Nothing is spent when an
 * arrival is refused. Records that are not admitted are ignored by [LtrGossip.onGossipMessage] (not stored, not
 * indexed, not forwarded) without punishing anyone.
 *
 * Numbers (derivation in [OnChainProofVerifier] and `docs/architecture.adoc`): the total stays [DEFAULT_OPEN_PER_MINUTE]
 * + [DEFAULT_RESERVED_PER_MINUTE] = 3 per minute with burst 20, as before the split, so the wait bound for a real
 * record is unchanged.
 *
 * Keys (publisher ids, payer keys) are held in memory only and never logged; at most [maxTrackedPeers] publishers and
 * [maxTrackedStanding] payers are tracked (least recently used dropped first). A payer is only tracked after it
 * passed the standing check, so fresh identities cannot flush the table.
 */
internal class OnChainIntakeLimiter(
    perPeerPerMinute: Double = DEFAULT_PER_PEER_PER_MINUTE,
    private val perPeerBurst: Int = DEFAULT_PER_PEER_BURST,
    openPerMinute: Double = DEFAULT_OPEN_PER_MINUTE,
    openBurst: Int = DEFAULT_OPEN_BURST,
    reservedPerMinute: Double = DEFAULT_RESERVED_PER_MINUTE,
    reservedBurst: Int = DEFAULT_RESERVED_BURST,
    perStandingPerMinute: Double = DEFAULT_PER_STANDING_PER_MINUTE,
    private val perStandingBurst: Int = DEFAULT_PER_STANDING_BURST,
    private val maxTrackedPeers: Int = MAX_TRACKED_PEERS,
    private val maxTrackedStanding: Int = MAX_TRACKED_STANDING,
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

    /** Where [tryAdmit] asks whether a payer is in good standing; [OnChainIntakeStanding.NONE] until bound. */
    @Volatile
    var standing: OnChainIntakeStanding = OnChainIntakeStanding.NONE

    private val perPeerRate = perPeerPerMinute / 60.0
    private val perStandingRate = perStandingPerMinute / 60.0
    private val open: Bucket
    private val reserved: Bucket
    private var refusedPeer = 0L
    private var refusedOpen = 0L
    private var refusedReserved = 0L

    private val peers =
        object : LinkedHashMap<PeerId, Bucket>(16, 0.75f, true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<PeerId, Bucket>): Boolean =
                size > maxTrackedPeers
        }
    private val standingBuckets =
        object : LinkedHashMap<Secp256k1PublicKey, Bucket>(16, 0.75f, true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<Secp256k1PublicKey, Bucket>): Boolean =
                size > maxTrackedStanding
        }

    init {
        require(maxTrackedPeers >= 1) { "maxTrackedPeers must be at least 1" }
        require(maxTrackedStanding >= 1) { "maxTrackedStanding must be at least 1" }
        require(perPeerBurst >= 1 && openBurst >= 1 && reservedBurst >= 1 && perStandingBurst >= 1) {
            "every burst must be at least 1"
        }
        listOf(perPeerPerMinute, openPerMinute, reservedPerMinute, perStandingPerMinute).forEach {
            require(it.isFinite() && it > 0.0) { "every rate must be finite and positive" }
        }
        val now = clockMillis()
        open = Bucket(openBurst, openPerMinute / 60.0, now)
        reserved = Bucket(reservedBurst, reservedPerMinute / 60.0, now)
    }

    /**
     * Decides one arrival from publisher [from] carrying a record signed by [payer]; spends tokens only when it
     * admits. The standing lookup runs outside the lock and only when the open share cannot serve the arrival.
     */
    fun tryAdmit(
        from: PeerId,
        payer: Secp256k1PublicKey,
    ): IntakeAdmission {
        synchronized(this) {
            val now = clockMillis()
            refillAll(now)
            val peer = peers.getOrPut(from) { Bucket(perPeerBurst, perPeerRate, now) }
            peer.refill(now)
            if (!peer.has()) {
                refusedPeer++
                return IntakeAdmission.REFUSED_PEER
            }
            if (open.has()) {
                open.take()
                peer.take()
                return IntakeAdmission.ADMITTED_OPEN
            }
        }
        // not under the lock: the lookup may compute a score and must not be able to re-enter or stall the limiter
        val good = runCatching { standing.hasGoodStanding(payer) }.getOrDefault(false)
        synchronized(this) {
            val now = clockMillis()
            refillAll(now)
            val peer = peers.getOrPut(from) { Bucket(perPeerBurst, perPeerRate, now) }
            peer.refill(now)
            if (!peer.has()) {
                refusedPeer++
                return IntakeAdmission.REFUSED_PEER
            }
            if (open.has()) {
                // a token came back while the lookup ran
                open.take()
                peer.take()
                return IntakeAdmission.ADMITTED_OPEN
            }
            if (!good) {
                refusedOpen++
                return IntakeAdmission.REFUSED_OPEN
            }
            val own = standingBuckets[payer]
            own?.refill(now)
            if (!reserved.has() || (own != null && !own.has())) {
                refusedReserved++
                return IntakeAdmission.REFUSED_RESERVED
            }
            val bucket = own ?: Bucket(perStandingBurst, perStandingRate, now).also { standingBuckets[payer] = it }
            reserved.take()
            bucket.take()
            peer.take()
            return IntakeAdmission.ADMITTED_RESERVED
        }
    }

    private fun refillAll(now: Long) {
        open.refill(now)
        reserved.refill(now)
    }

    /** How many arrivals were refused so far, per class; an aggregate, nobody is identifiable from it. */
    @Synchronized
    fun refusals(): IntakeRefusals = IntakeRefusals(refusedPeer, refusedOpen, refusedReserved)

    /** Total of [refusals]. */
    @Synchronized
    fun refusedCount(): Long = refusedPeer + refusedOpen + refusedReserved

    internal companion object {
        /** Open share of the intake of unproven on-chain records: 2 per minute. */
        const val DEFAULT_OPEN_PER_MINUTE = 2.0
        const val DEFAULT_OPEN_BURST = 14

        /** Reserved share, for payers in good standing only: 1 per minute. Open + reserved = 3 per minute, burst 20. */
        const val DEFAULT_RESERVED_PER_MINUTE = 1.0
        const val DEFAULT_RESERVED_BURST = 6

        /** Total intake rate, unchanged from before the split. */
        const val TOTAL_PER_MINUTE = DEFAULT_OPEN_PER_MINUTE + DEFAULT_RESERVED_PER_MINUTE
        const val TOTAL_BURST = DEFAULT_OPEN_BURST + DEFAULT_RESERVED_BURST

        /** Per publisher key: one per minute. */
        const val DEFAULT_PER_PEER_PER_MINUTE = 1.0
        const val DEFAULT_PER_PEER_BURST = 4

        /**
         * Per payer in good standing, reserved share only: a quarter of the reserved rate, so that a single identity
         * with standing can never take every refill of the reserve; at least four such payers are needed to drain it.
         * (The burst below still lets one payer take 4 of the 6 burst tokens once.)
         */
        const val DEFAULT_PER_STANDING_PER_MINUTE = 0.25
        const val DEFAULT_PER_STANDING_BURST = 4
        const val MAX_TRACKED_PEERS = 1_024
        const val MAX_TRACKED_STANDING = 1_024
    }
}
