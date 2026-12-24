package net.lapisphilosophorum.lapisnet.virtus

import io.github.oshai.kotlinlogging.KotlinLogging
import io.ipfs.cid.Cid
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey

private val logger = KotlinLogging.logger {}

/**
 * Wraps an [LtrRecord.contentId] byte array with value equality, so it can be used as a
 * `HashMap`/`HashSet` key - a plain `ByteArray` uses reference equality. Mirrors
 * [net.lapisphilosophorum.lapisnet.trust.GrantContentId] exactly, duplicated locally rather than
 * reused: `lapis-net-virtus` has no dependency edge to `lapis-net-trust` (see this module's
 * `build.gradle.kts` comment - Virtus is a sibling scoring dimension, not built on Veritas).
 * Internal: only [LtrRecordIndex] (same package) needs this.
 */
internal data class LtrContentId(
    private val bytes: ByteArray,
) {
    override fun equals(other: Any?): Boolean = other is LtrContentId && bytes.contentEquals(other.bytes)

    override fun hashCode(): Int = bytes.contentHashCode()

    fun toHex(): String = bytes.joinToString("") { "%02x".format(it) }
}

/**
 * Bounded, in-memory index of [LtrRecord]s received (locally created or via gossip), keyed by
 * content id and by `(cid, viewId)` pair. Mirrors
 * [net.lapisphilosophorum.lapisnet.trust.VeritasGrantIndex]'s two-cap eviction/persistence
 * pattern precisely - see that class's doc comment for the full round-2/round-3 reasoning this
 * structure is copied from (evicting in-memory tracking cap vs. a separate, non-evicting,
 * hard-capped persistence cap, and why those need to be two independent resources).
 *
 * **One deliberate behavioral difference from [net.lapisphilosophorum.lapisnet.trust.VeritasGrantIndex]:**
 * nothing here ever resolves multiple records for the same `(cid, viewId)` pair down to one
 * winner. [recordsFor] returns EVERY tracked record for that pair, because per the Virtus spec
 * note's "Akkumulationslogik" section, every boost accumulates independently - there is no
 * backward-hash chain and no "latest wins" resolution (see [LtrRecord]'s own doc comment). The
 * reverse index is therefore keyed off a plain `(Cid, Secp256k1PublicKey)` pair (not a
 * `(Secp256k1PublicKey, Secp256k1PublicKey)` truster/target pair like `VeritasGrantIndex`), still
 * mapping to a `MutableList<LtrRecord>`, kept in sync on eviction via `removeEldestEntry` exactly
 * like `VeritasGrantIndex`'s own reverse index.
 */
class LtrRecordIndex internal constructor(
    private val maxTracked: Int = MAX_TRACKED_RECORDS,
    private val maxPersisted: Int = MAX_PERSISTED_RECORDS,
    private val maxUnverifiedOnChain: Int = MAX_UNVERIFIED_ONCHAIN_RECORDS,
) {
    /** Public entry point - always uses [MAX_TRACKED_RECORDS]/[MAX_PERSISTED_RECORDS]. The
     * internal constructor above exists purely as a test seam, mirroring
     * [net.lapisphilosophorum.lapisnet.trust.VeritasGrantIndex]'s own constructor pattern. */
    constructor() : this(MAX_TRACKED_RECORDS, MAX_PERSISTED_RECORDS, MAX_UNVERIFIED_ONCHAIN_RECORDS)

    init {
        require(maxUnverifiedOnChain >= 1) { "maxUnverifiedOnChain must be at least 1" }
    }

    /**
     * Tells whether a record carries proven weight: Lightning records (verified on receipt) and on-chain records
     * whose payment the chain verifier has confirmed. Everything else is an unproven on-chain record, which is free
     * to create and therefore limited to [maxUnverifiedOnChain] places that never push out a proven record. Called
     * under this index's lock, so it must not call back into this index; the verifier's own lock comes second
     * (lock order: index, then verifier, never the other way round).
     */
    @Volatile
    internal var isVerified: (LtrRecord) -> Boolean = { it.proof is LightningProof }

    /**
     * Called after a record was newly added, outside this index's lock. It must return at once (it only hands the
     * record to a bounded queue); whatever it throws is swallowed.
     */
    @Volatile
    internal var onAdded: ((LtrRecord) -> Unit)? = null

    private val recordsByPair = HashMap<Pair<Cid, Secp256k1PublicKey>, MutableList<LtrRecord>>()

    /**
     * In insertion order (a plain [LinkedHashMap]; nothing ever re-orders it, so the access-order variant of
     * [net.lapisphilosophorum.lapisnet.trust.VeritasGrantIndex.grantsByContentId] was FIFO anyway). Eviction is
     * explicit, see [addLocked]: unproven on-chain records go first.
     */
    private val recordsByContentId = LinkedHashMap<LtrContentId, LtrRecord>()

    /**
     * Content ids of on-chain records that were unproven when they were added, oldest first. An entry that was proven
     * in the meantime is only noticed (and dropped from this set) when it comes up for eviction, so a proven record is
     * never evicted in place of an unproven one.
     */
    private val unverifiedOnChain = LinkedHashSet<LtrContentId>()

    /** Backing set for [tryReservePersistence] - a plain [HashSet] that rejects (never evicts) once full. A
     * reservation is given back only when its record leaves the index through [remove] or an eviction in [add] and is
     * not a Lightning record (whose reservation and manifest line carry the spent payment hash and stay). */
    private val persistedContentIds = HashSet<LtrContentId>()

    /** Key of [spentLightningPayments]: a Lightning payment hash spent for a `(cid, viewId)` pair. */
    private data class SpentPayment(
        val cid: Cid,
        val viewId: Secp256k1PublicKey,
        val paymentHash: LtrContentId,
    )

    /**
     * Wave R3: payment hashes of Lightning records that [remove] dropped (expired at restart), so the C1 rule
     * "a Lightning payment backs at most one record per (cid, viewId)" survives the expiry: without this a spent
     * preimage (public once gossiped) could be recorded again, with a fresh timestamp and full weight. Bounded by
     * [maxTracked]; the oldest entry is forgotten first.
     */
    private val spentLightningPayments =
        LinkedHashSet<SpentPayment>()

    /**
     * Adds [record] to the index. Returns `true` iff it was newly added; `false` for a duplicate
     * (by content id), a signature-invalid record, or - for a [LightningProof]-backed record - one
     * whose [LightningProof.paymentHash] already backs another tracked record for the same
     * `(cid, viewId)` pair - **never throws**, mirroring
     * [net.lapisphilosophorum.lapisnet.trust.VeritasGrantIndex.add]'s "last line of defense
     * before untrusted gossip data reaches this node's in-memory state" contract exactly,
     * including the defensive re-verification of [record]'s signature.
     *
     * **Round-2 atomicity fix - THIS METHOD is now the single authoritative, atomic gate for BOTH
     * invariants (content-id dedup AND payment-hash dedup).** Two independent round-2 reviewers
     * converged on the same finding: the payment-hash check-then-act used to be split across two
     * separate `@Synchronized` lock acquisitions - a read-only pre-check
     * ([hasLightningPaymentBeenUsed], consulted by [canAccept]/[LtrGossip.announce]) and this
     * method's mutation, acquired separately. Because a JVM intrinsic lock is released between two
     * separate `@Synchronized` calls, N concurrent callers could all pass the pre-check (none of
     * them had committed yet), then all successfully call this method - each with a *different*
     * content id (a fresh nonce/payer key per [LtrRecord.create] call, exactly what
     * `POST /api/ltr/lightning` produces per request), so the content-id dedup below never caught
     * them either. One real payment could thereby mint N times its weight within one race window.
     *
     * The fix: the payment-hash nullifier check now runs INSIDE this method's own `@Synchronized`
     * critical section, immediately before the mutation, exactly mirroring how the content-id dedup
     * immediately below it already was atomic. [hasLightningPaymentBeenUsed] is itself
     * `@Synchronized` on this same instance - calling it from here is safely reentrant (a JVM
     * intrinsic lock may be re-acquired by the thread that already holds it) and does NOT release
     * the lock in between, so no other thread's [add] can interleave between the check and the
     * commit. Whichever caller's thread wins this method's lock first only ever mutates the
     * `(cid, viewId)` pair; every other concurrent caller racing on the same payment hash sees the
     * winner's record already present and is atomically rejected - "exactly one winner" is now a
     * true invariant of this method alone, not an accident of scheduling.
     *
     * [canAccept] (gossip path) and the inline pre-check in [LtrGossip.announce] (local
     * self-announce path) remain in place as cheap, non-mutating early-outs - they save an
     * unnecessary `storage.put()` for a record that is obviously going to be rejected - but they
     * are no longer the only enforcement, and this method's return value is trustworthy on its own
     * even if a caller skips them entirely or loses its own race against them.
     */
    fun add(record: LtrRecord): Boolean {
        val evicted = ArrayList<LtrRecord>()
        val added = addLocked(record, evicted)
        // outside the lock (see onEvicted): the listener takes its own locks
        if (evicted.isNotEmpty()) {
            val listener = onEvicted
            if (listener != null) {
                for (e in evicted) {
                    runCatching { listener(e) }
                        .onFailure {
                            logger.debug { "LTR record eviction listener failed (${it.javaClass.simpleName})" }
                        }
                }
            }
        }
        if (added) {
            runCatching { onAdded?.invoke(record) }
                .onFailure { logger.debug { "LTR record listener failed (${it.javaClass.simpleName})" } }
        }
        return added
    }

    /**
     * Called, outside this index's lock, for every record this index evicted to make room (never for [remove]). The
     * reservation of a non-Lightning victim was already released under the lock; the listener lets the owner of the
     * manifest give the victim's line back as well. It must return at once; whatever it throws is swallowed.
     */
    @Volatile
    internal var onEvicted: ((LtrRecord) -> Unit)? = null

    /** Whether [id] currently holds a persistence reservation (see [tryReservePersistence]). */
    @Synchronized
    internal fun isPersistenceReserved(id: LtrContentId): Boolean = persistedContentIds.contains(id)

    @Synchronized
    private fun addLocked(
        record: LtrRecord,
        evicted: MutableList<LtrRecord>,
    ): Boolean =
        runCatching {
            if (!LtrRecord.verify(record)) return@runCatching false
            val id = LtrContentId(record.contentId())
            if (recordsByContentId.containsKey(id)) return@runCatching false
            val proof = record.proof
            if (proof is LightningProof && hasLightningPaymentBeenUsed(record.cid, record.viewId, proof.paymentHash)) {
                return@runCatching false
            }
            val unproven = proof is OnChainProof && !isVerifiedSafe(record)
            if (unproven) {
                while (unverifiedOnChain.size >= maxUnverifiedOnChain && evictOldestUnverified(evicted)) {
                    // each round frees or promotes one entry
                }
                // an unproven newcomer never pushes out a protected entry
                if (recordsByContentId.size >= maxTracked && !evictOldestUnverified(evicted)) return@runCatching false
            } else if (recordsByContentId.size >= maxTracked) {
                if (!evictOldestUnverified(evicted)) dropLocked(recordsByContentId.keys.first())?.let { evicted += it }
            }
            recordsByContentId[id] = record
            recordsByPair.getOrPut(record.cid to record.viewId) { mutableListOf() }.add(record)
            if (unproven) unverifiedOnChain.add(id)
            true
        }.getOrDefault(false).also {
            // An evicted record that is not a Lightning record gives its persistence reservation back, exactly as
            // remove() does: otherwise a stream of free, never-proven records would use up the (never-evicting)
            // reservations and, with them, the manifest lines, until no record - Lightning included - is persisted
            // any more. A Lightning record keeps both (its manifest line carries the spent payment hash).
            for (e in evicted) {
                if (e.proof !is LightningProof) persistedContentIds.remove(LtrContentId(e.contentId()))
            }
        }

    private fun isVerifiedSafe(record: LtrRecord): Boolean = runCatching { isVerified(record) }.getOrDefault(false)

    /**
     * Under the lock: evicts the oldest record that is still unproven. Entries that were proven since are only taken
     * out of [unverifiedOnChain] on the way. `false` if no unproven record is left.
     */
    private fun evictOldestUnverified(evicted: MutableList<LtrRecord>): Boolean {
        val iterator = unverifiedOnChain.iterator()
        while (iterator.hasNext()) {
            val id = iterator.next()
            val tracked = recordsByContentId[id]
            iterator.remove()
            if (tracked == null || isVerifiedSafe(tracked)) continue
            dropLocked(id)?.let { evicted += it }
            return true
        }
        return false
    }

    /** Under the lock: takes a record out of the content-id and the pair maps. */
    private fun dropLocked(id: LtrContentId): LtrRecord? {
        val evicted = recordsByContentId.remove(id) ?: return null
        unverifiedOnChain.remove(id)
        val pairKey = evicted.cid to evicted.viewId
        val bucket = recordsByPair[pairKey]
        bucket?.remove(evicted)
        if (bucket != null && bucket.isEmpty()) recordsByPair.remove(pairKey)
        return evicted
    }

    /**
     * Cheap, non-mutating, no-I/O admission pre-check: `true` iff [record] is not already tracked
     * by content id, AND - for a [LightningProof]-backed record - its [LightningProof.paymentHash]
     * has not already backed another tracked record for the same `(cid, viewId)` pair (see
     * [hasLightningPaymentBeenUsed]'s doc comment for the full "spent payment-hash" reasoning).
     * Mirrors [net.lapisphilosophorum.lapisnet.trust.VeritasGrantIndex.canAccept]'s contract for
     * the content-id half exactly - see that method's doc comment for why this alone does not
     * bound durable persistence.
     *
     * **Round-2: this is a cheap early-out, NOT the atomic gate.** [add] is the sole authoritative,
     * atomic enforcement of both invariants (see [add]'s doc comment) - this method's read-only
     * pre-check and [add]'s later mutation are still two separate `@Synchronized` acquisitions, so
     * a concurrent caller can race between them exactly as before. That race is now harmless: it
     * only wastes a [tryReservePersistence]/`storage.put()` call for a record [add] is going to
     * reject anyway, because [add] re-checks and rejects atomically regardless of what this method
     * returned. Callers must not treat a `true` result here as a guarantee that [add] will also
     * accept the same record.
     *
     * Consulted by [LtrGossip.onGossipMessage] as its step-1 gate for gossip-received records -
     * both halves (content-id AND payment-hash dedup) are exactly what a gossip delivery needs:
     * an exact-content-id redelivery must never re-propagate, and neither must a genuinely new
     * record that reuses an already-spent payment hash.
     *
     * **NOT used directly by [LtrGossip.announce]** - the local self-announce path re-announces
     * the SAME already-tracked [LtrRecord] object on retry (to work around gossip-mesh warm-up
     * delivery flakiness - see [net.lapisphilosophorum.lapisnet.virtus.TwoNodeLtrGossipIntegrationTest]),
     * and that harmless, idempotent re-send must still re-publish even though the content id is
     * already tracked - behavior this method's content-id half would incorrectly veto. [announce]
     * therefore consults [isTrackedByContentId] and [hasLightningPaymentBeenUsed] directly, with
     * the extra "only reject a genuinely NEW record" precondition this method doesn't need. The
     * underlying dedup logic (payment-hash reuse) still lives in exactly one place -
     * [hasLightningPaymentBeenUsed] - both call sites just apply it with the preconditions their
     * own caller's retry semantics require.
     */
    @Synchronized
    fun canAccept(record: LtrRecord): Boolean {
        if (isTrackedByContentId(record)) return false
        val proof = record.proof
        if (proof is LightningProof && hasLightningPaymentBeenUsed(record.cid, record.viewId, proof.paymentHash)) {
            return false
        }
        return true
    }

    /** `true` iff [record]'s content id is already tracked - the content-id-only half of
     * [canAccept], exposed separately so [LtrGossip.announce] can distinguish "this exact record
     * was already accepted, a harmless re-send" from "this is a genuinely new record" (see
     * [canAccept]'s doc comment for why [announce] cannot use [canAccept] directly). */
    @Synchronized
    internal fun isTrackedByContentId(record: LtrRecord): Boolean =
        recordsByContentId.containsKey(LtrContentId(record.contentId()))

    /**
     * `true` iff `(cid, viewId)` already has a tracked record whose [LtrRecord.proof] is a
     * [LightningProof] carrying this exact [paymentHash] - the "spent payment-hash" nullifier
     * that stops the SAME already-bound `(cid, viewId, paymentHash)` triple from backing more than
     * one accepted [LtrRecord] (see the Virtus spec note and
     * [LightningProofVerifier.canonicalMemo]'s doc comment: the invoice's own signed memo already
     * binds one payment to exactly one `(cid, viewId)` pair - this check additionally ensures that
     * binding can only be spent once, mirroring a Lightning-style anti-double-spend nullifier).
     * Consulted by [canAccept] and the inline pre-check in [LtrGossip.announce] as a cheap early-out
     * for every [LightningProof] record, and consulted AGAIN by [add] itself - under [add]'s own
     * lock acquisition, immediately before the mutation - as the actual atomic gate (see [add]'s
     * doc comment for the round-2 fix this enables). The underlying dedup logic lives in exactly
     * this one place; every call site applies it, but only [add]'s own invocation is
     * security-load-bearing.
     *
     * **Deliberately scoped to `(cid, viewId, paymentHash)`, NOT global.** The same payment
     * funding two DIFFERENT `(cid, viewId)` pairs is a separate, out-of-scope concern here -
     * [LightningProofVerifier.canonicalMemo] already binds one payment to exactly one
     * `(cid, viewId)` pair inside the invoice's own BOLT-11-signed memo, so a payer cannot spoof a
     * *different* `(cid, viewId)` with the same payment without a fresh, differently-memo'd
     * invoice (which [LightningProofVerifier.verify] would reject as a memo mismatch). This check
     * only stops the SAME already-bound triple from being resubmitted to mint additional weight.
     *
     * **Known gap - bounded by [MAX_TRACKED_RECORDS] eviction, not a silent oversight.** This
     * method only sees records still present in [recordsByContentId]'s evicting, access-order LRU
     * cap (see [recordsFor], which this delegates to). If the original record backed by
     * [paymentHash] is evicted - the index is at [MAX_TRACKED_RECORDS] capacity and this pair's
     * record happens to be the least recently touched - a resubmission of the same payment after
     * that eviction is no longer caught here and would be accepted as though it were a fresh
     * payment. This is a bounded, acknowledged gap, deliberately documented rather than hidden -
     * mirrors this codebase's established precedent for eviction-vs-invariant tradeoffs (see
     * [OnChainProof]'s "Known gap" doc comment and
     * [net.lapisphilosophorum.lapisnet.trust.VeritasGrantIndex]'s own round-2/round-3 eviction-cap
     * doc comments).
     */
    @Synchronized
    internal fun hasLightningPaymentBeenUsed(
        cid: Cid,
        viewId: Secp256k1PublicKey,
        paymentHash: ByteArray,
    ): Boolean =
        recordsFor(cid, viewId).any { existing ->
            val existingProof = existing.proof
            existingProof is LightningProof && existingProof.paymentHash.contentEquals(paymentHash)
        } ||
            SpentPayment(cid, viewId, LtrContentId(paymentHash.copyOf())) in spentLightningPayments

    /**
     * Wave R3: removes [record] (expired or, wave R4, too far ahead at restart) from the index and releases its persistence reservation. A
     * Lightning record leaves its payment hash behind as a spent-payment nullifier (see [spentLightningPayments]).
     * `true` iff the record was tracked. Never throws.
     *
     * A Lightning record keeps its persistence reservation, because its manifest line is retained on expiry: reservations
     * and manifest lines must not drift apart, or a later reservation could succeed without room for its line.
     */
    @Synchronized
    internal fun remove(record: LtrRecord): Boolean =
        runCatching {
            val id = LtrContentId(record.contentId())
            if (record.proof !is LightningProof) persistedContentIds.remove(id)
            val tracked = dropLocked(id) ?: return@runCatching false
            val proof = tracked.proof
            if (proof is LightningProof) {
                spentLightningPayments.add(
                    SpentPayment(tracked.cid, tracked.viewId, LtrContentId(proof.paymentHash.copyOf())),
                )
                while (spentLightningPayments.size > maxTracked) {
                    spentLightningPayments.remove(spentLightningPayments.first())
                }
            }
            true
        }.getOrDefault(false)

    /**
     * Admission gate purely for **durable persistence** - a bounded, non-evicting,
     * hard-reject-once-[maxPersisted] cap, entirely separate from [recordsByContentId]'s evicting
     * cap. Mirrors
     * [net.lapisphilosophorum.lapisnet.trust.VeritasGrantIndex.tryReservePersistence]'s contract
     * exactly, including atomic reserve-before-put semantics and idempotency per content id.
     */
    @Synchronized
    fun tryReservePersistence(record: LtrRecord): Boolean {
        val id = LtrContentId(record.contentId())
        if (persistedContentIds.contains(id)) return true
        if (persistedContentIds.size >= maxPersisted) return false
        persistedContentIds.add(id)
        return true
    }

    /** Every tracked record for the `(cid, viewId)` pair, in insertion order - unlike
     * [net.lapisphilosophorum.lapisnet.trust.VeritasGrantIndex.grantsFor], this is never resolved
     * down to a single winner (see this class's doc comment). */
    @Synchronized
    internal fun recordsFor(
        cid: Cid,
        viewId: Secp256k1PublicKey,
    ): List<LtrRecord> = recordsByPair[cid to viewId]?.toList() ?: emptyList()

    /** Every tracked on-chain record in insertion order (oldest first), for the verifier's sweep. */
    @Synchronized
    internal fun onChainRecordsInOrder(): List<LtrRecord> =
        recordsByContentId.values.filter { it.proof is OnChainProof }

    /** Every distinct `(cid, viewId)` pair with at least one tracked record. */
    @Synchronized
    internal fun allPairs(): Set<Pair<Cid, Secp256k1PublicKey>> = recordsByPair.keys.toSet()

    companion object {
        /**
         * Upper bound on distinct records tracked from gossip. Borrowed in *magnitude* from
         * [net.lapisphilosophorum.lapisnet.trust.VeritasGrantIndex.MAX_TRACKED_GRANTS] but NOT its
         * social-graph-size (Dunbar's-number) justification - LTR records scale with content and
         * engagement volume, a fundamentally different growth driver than a personal trust graph's
         * edge count. This number is provisional, chosen for parity with the existing precedent
         * rather than derived from real pilot usage data; revisit once actual Virtus traffic
         * volumes are observed.
         */
        const val MAX_TRACKED_RECORDS = 64_000

        /**
         * Upper bound on distinct records this node will durably persist via `NabuStorage.put()`
         * from gossip - see [tryReservePersistence] and
         * [net.lapisphilosophorum.lapisnet.trust.VeritasGrantIndex.MAX_PERSISTED_GRANTS]'s doc
         * comment for the full reasoning this mirrors. Same provisional-magnitude caveat as
         * [MAX_TRACKED_RECORDS] applies.
         */
        const val MAX_PERSISTED_RECORDS = 64_000

        /**
         * Places for on-chain records whose payment is not (yet) proven. Such a record costs nothing to make, so this
         * share of [MAX_TRACKED_RECORDS] is all that spam can ever occupy, and the oldest unproven record makes room
         * for a new one; proven and Lightning records are not touched by it. 8 000 places at the intake of
         * [OnChainIntakeLimiter] (3 per minute) mean an unproven record lives for about 44 hours, longer than the
         * verifier needs to reach a real record that arrived last (see [OnChainProofVerifier]).
         */
        const val MAX_UNVERIFIED_ONCHAIN_RECORDS = 8_000
    }
}
