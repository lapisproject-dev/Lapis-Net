package net.lapisphilosophorum.lapisnet.storage

import io.libp2p.core.PeerId
import java.math.BigInteger

/**
 * The candidate bookkeeping of one [DhtWalker] walk, kept free of any I/O so it can be tested on its
 * own. It exists because a walk that sorted ONE list by distance and cut it at `2 * count` could be
 * emptied by a single responder (finding W1, 2026-12-24): naming 20 near-key fakes pushed every honest,
 * farther candidate out of the window, and the fakes then failed or stalled, so the walk ended without
 * the record holder.
 *
 * Rules (each answers one part of that attack):
 * - A failed candidate leaves the list at once ([markFailed]) and frees its slot; it stays in the
 *   `seen` set, so nobody can re-introduce it.
 * - Of one response only the `maxPerResponse` entries closest to the key are admitted - with a window of
 *   `count`, farther ones could not change convergence anyway. Self, the responder itself and already
 *   seen IDs are dropped BEFORE that cut, so they use up no quota.
 * - When the list exceeds `2 * count`, the introducer ("source") holding the most PENDING candidates
 *   loses its farthest one - never simply the farthest overall - so one source cannot displace
 *   another's candidates while it holds the most slots. Entries from the routing table (source
 *   `null`) lose a tie against any peer-introduced source.
 * - A batch takes at most one candidate per source while others are pending (also from OUTSIDE the
 *   window), so a flooding responder gets one slot per round, not all of them. With a single source the
 *   batch is filled up to `alpha` as before.
 * - Before that, RESPONDED entries outside the window are parked (they stop using live slots, so a newly
 *   found closer candidate is not evicted in favour of a far responder). Only RESPONDED entries beyond
 *   the `count` closest RESPONDED ones are dropped - [result] never uses them and they never get
 *   removed otherwise - so pending near-key fakes cannot push honest responders out.
 * - [result] prefers peers that actually answered; never-queried ones only fill up.
 *
 * Not thread-safe: used on the walk's calling thread only.
 */
internal class WalkCandidates(
    private val key: ByteArray,
    self: PeerId,
    private val count: Int,
    private val alpha: Int,
    private val maxPerResponse: Int,
) {
    enum class State { PENDING, RESPONDED, FAILED }

    class Candidate(
        val peer: DhtWalker.WalkPeer,
        val distance: BigInteger,
        val source: PeerId?,
        var state: State = State.PENDING,
    )

    private val seen = HashSet<PeerId>().apply { add(self) }
    private val live = ArrayList<Candidate>()

    /** RESPONDED entries pushed out of the live window; at most `count` answered entries are kept in all. */
    private val parked = ArrayList<Candidate>()

    /** A routing-table entry (no introducer). */
    fun addLocal(peer: DhtWalker.WalkPeer) {
        if (seen.add(peer.peerId)) live += Candidate(peer, keyDistance(key, peer.peerId.bytes), null)
        trim()
    }

    /** The `closerPeers` of [responder]; returns how many entries were admitted. */
    fun addFromResponse(
        responder: PeerId,
        peers: List<DhtWalker.WalkPeer>,
    ): Int {
        val fresh = LinkedHashMap<PeerId, DhtWalker.WalkPeer>()
        for (peer in peers) {
            if (peer.peerId != responder && peer.peerId !in seen) fresh.putIfAbsent(peer.peerId, peer)
        }
        val admitted =
            fresh.values
                .map { Candidate(it, keyDistance(key, it.peerId.bytes), responder) }
                .sortedBy { it.distance }
                .take(maxPerResponse)
        for (candidate in admitted) {
            seen += candidate.peer.peerId
            live += candidate
        }
        trim()
        return admitted.size
    }

    /** The next peers to query, or empty once the window holds nothing pending (converged). */
    fun nextBatch(): List<Candidate> {
        live.sortBy { it.distance }
        val window = live.take(count)
        if (window.none { it.state == State.PENDING }) return emptyList()
        val batch = ArrayList<Candidate>(alpha)
        val sources = HashSet<PeerId?>()
        for (candidate in window) {
            if (batch.size >= alpha) break
            if (candidate.state == State.PENDING && sources.add(candidate.source)) batch += candidate
        }
        for (candidate in live.drop(count)) {
            if (batch.size >= alpha) break
            if (candidate.state == State.PENDING && sources.add(candidate.source)) batch += candidate
        }
        for (candidate in window) {
            if (batch.size >= alpha) break
            if (candidate.state == State.PENDING && candidate !in batch) batch += candidate
        }
        return batch
    }

    fun markResponded(candidate: Candidate) {
        if (candidate.state == State.PENDING) candidate.state = State.RESPONDED
    }

    /** Removes [candidate] from the live list; its ID stays seen. */
    fun markFailed(candidate: Candidate) {
        candidate.state = State.FAILED
        live.remove(candidate)
    }

    /** Peers that answered, closest first, filled up with never-queried ones; at most `count`. */
    fun result(): List<DhtWalker.WalkPeer> {
        val sorted = live.sortedBy { it.distance }
        val answered = (sorted.filter { it.state == State.RESPONDED } + parked).sortedBy { it.distance }
        val pending = sorted.filter { it.state == State.PENDING }
        return (answered + pending).take(count).map { it.peer }
    }

    internal fun sizeForTest(): Int = live.size

    internal fun liveIdsForTest(): Set<PeerId> = live.map { it.peer.peerId }.toSet()

    private fun trim() {
        val limit = 2 * count
        while (live.size > limit) {
            // A RESPONDED entry outside the window (`count` closest live) frees its live slot for a newly
            // found closer candidate, but it is parked, not dropped: it may still belong to result(), and
            // an evicted peer could never be re-introduced (it stays in `seen`). Pending candidates ahead
            // of it may yet fail, so ranking it against them would lose honest responders.
            live.sortBy { it.distance }
            val outside = live.withIndex().lastOrNull { (i, c) -> i >= count && c.state == State.RESPONDED }
            if (outside != null) {
                parked += live.removeAt(outside.index)
                continue
            }
            val pending = live.filter { it.state == State.PENDING }
            val victim =
                if (pending.isEmpty()) {
                    live.maxBy { it.distance }
                } else {
                    pending
                        .groupBy { it.source }
                        .values
                        .maxWith(
                            compareBy<List<Candidate>> { it.size }
                                .thenBy { it.first().source != null }
                                .thenBy { group -> group.maxOf { it.distance } },
                        ).maxBy { it.distance }
                }
            live.remove(victim)
        }
        trimAnswered()
    }

    /** Keeps only the `count` closest RESPONDED entries (live and parked): [result] never uses more. */
    private fun trimAnswered() {
        while (true) {
            val answered = live.filter { it.state == State.RESPONDED } + parked
            if (answered.size <= count) return
            val farthest = answered.maxBy { it.distance }
            if (!parked.remove(farthest)) live.remove(farthest)
        }
    }
}
