package net.lapisphilosophorum.lapisnet.virtus

import fr.acinq.bitcoin.ScriptWitness
import fr.acinq.bitcoin.Transaction
import io.github.oshai.kotlinlogging.KotlinLogging
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.job
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import net.lapisphilosophorum.lapisnet.chain.BitcoinAddressDerivation
import net.lapisphilosophorum.lapisnet.chain.BlockHeaders
import net.lapisphilosophorum.lapisnet.chain.BoundedElectrumClient
import net.lapisphilosophorum.lapisnet.chain.DIFFICULTY_FLOOR_TARGET
import net.lapisphilosophorum.lapisnet.chain.ElectrumMode
import net.lapisphilosophorum.lapisnet.chain.ElectrumRpc
import net.lapisphilosophorum.lapisnet.chain.ElectrumRpcException
import net.lapisphilosophorum.lapisnet.chain.ElectrumServerConfig
import net.lapisphilosophorum.lapisnet.chain.ElectrumTransportPolicy
import net.lapisphilosophorum.lapisnet.chain.HistoryTooLargeException
import net.lapisphilosophorum.lapisnet.chain.MIN_CONFIRMATIONS
import net.lapisphilosophorum.lapisnet.chain.MerkleVerifier
import net.lapisphilosophorum.lapisnet.chain.SocksProxyConfig
import net.lapisphilosophorum.lapisnet.chain.TxNotFoundException
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
import java.math.BigInteger
import java.nio.file.Path
import java.security.MessageDigest
import java.util.Random
import java.util.concurrent.atomic.AtomicBoolean

private val logger = KotlinLogging.logger {}

/** Longest tolerated time by which a record's timestamp may lie after the block that confirmed its payment. */
private const val MAX_SECONDS_AFTER_BLOCK = 7_200L
private const val OP_RETURN: Byte = 0x6a

/** `OP_RETURN`, push of 36 bytes, `LNV1`. */
private val BINDING_PREFIX = byteArrayOf(OP_RETURN, 0x24) + OnChainCommitment.MAGIC.toByteArray(Charsets.US_ASCII)

/** Size of a transaction that could be confused with an inner node of a merkle tree. */
private const val AMBIGUOUS_TX_SIZE = 64

internal data class VerifierLimits(
    val maxQueuedOutpoints: Int = 2_048,
    val maxCandidatesPerOutpoint: Int = 16,
    val maxTrackedOutpoints: Int = 6_144,
    /** Outpoints per payer key whose transaction has not been fetched yet (see [OnChainProofVerifier.enqueue]). */
    val maxUnprovenPerPayer: Int = 32,
    /** Outpoints whose transaction no server knows, kept for retries; the oldest are dropped beyond this. */
    val maxNotFoundOutpoints: Int = 512,
    /**
     * After a never-confirmed outpoint was forgotten, the sweep does not offer it again for this long. This only
     * lowers the load (an outpoint comes back at most about `maxNotFoundOutpoints / cooldown` per second); the bound
     * on the waiting time of a real record comes from the rotating sweep and the first-in-first-out sweep share.
     */
    val forgottenCooldownSeconds: Long = 24 * 3_600,
    /** Share of the fresh queue that gossip arrivals may use (and evict within); the rest is reserved for the sweep. */
    val gossipQueueShare: Double = 0.5,
    val maxStatuses: Int = LtrRecordIndex.MAX_TRACKED_RECORDS,
    val jobTimeoutMillis: Long = 45_000,
    val sweepIntervalMillis: Long = 60_000,
    val unconfirmedRetrySeconds: Long = 600,
    val unconfirmedExpirySeconds: Long = 72 * 3_600,
    val notFoundBaseSeconds: Long = 600,
    val notFoundMaxSeconds: Long = 6 * 3_600,
    val notFoundExpirySeconds: Long = 7 * 24 * 3_600,
    val failureBaseSeconds: Long = 30,
    val failureMaxSeconds: Long = 3_600,
    val unprovableRetrySeconds: Long = 6 * 3_600,
)

/** At most [capacity] calls in a burst, then [perSecond] calls per second. */
internal class TokenBucket(
    private val capacity: Int = 10,
    private val perSecond: Double = 1.0,
    private val clockMillis: () -> Long = System::currentTimeMillis,
) {
    private var tokens = capacity.toDouble()
    private var last = clockMillis()

    /** Takes a token and returns `0`, or returns how many milliseconds until one is available. */
    @Synchronized
    fun tryTake(): Long {
        val now = clockMillis()
        tokens = minOf(capacity.toDouble(), tokens + maxOf(0L, now - last) / 1000.0 * perSecond)
        last = now
        if (tokens >= 1.0) {
            tokens -= 1.0
            return 0
        }
        return Math.ceil((1.0 - tokens) / perSecond * 1000.0).toLong().coerceAtLeast(1)
    }
}

/** Numbers and enums only, for the status panel. */
data class VerifierStatus(
    val mode: ElectrumMode,
    val serverCount: Int,
    val queueLength: Int,
    val lastErrorClass: String?,
)

/**
 * Checks [OnChainProof] records against the Bitcoin chain, off the gossip path: [enqueue] only puts a record into
 * a bounded queue, a single worker does the network calls, and [statusOf] only reads what is known.
 *
 * A record is verified iff its transaction (authenticated by its txid) pays `P2WPKH(HASH160(viewId))` at least the
 * record's value at the claimed output, carries exactly one matching `LNV1` commitment ([OnChainCommitment]), is
 * contained in a block ([MerkleVerifier]) from which [MIN_CONFIRMATIONS] chained headers with proof of work above
 * [DIFFICULTY_FLOOR_TARGET] exist, and is not stamped more than two hours after that block. One payment output
 * backs at most one record: the oldest timestamp wins, then the smallest encoded bytes.
 *
 * The Electrum server is not trusted: a wrong answer can delay a result. Weight is only created by headers with
 * proof of work above the floor, but those are not tied to the real best chain (no checkpoint, no second server):
 * the mining cost is one-time, and one forged chain can back many fabricated payments for every node that uses
 * that server, which includes any on-path attacker on the plaintext default transport. See the architecture
 * document, section "Trust in the server, and privacy".
 *
 * **How long can a real record wait behind spam?** Arrivals of unproven records are limited before they reach this
 * class ([OnChainIntakeLimiter], [LtrRecordIndex.MAX_UNVERIFIED_ONCHAIN_RECORDS]); here the order of work matters:
 *  - [pick] rotates strictly between due retries, gossip arrivals and the sweep share, so the sweep share is served at
 *    least every third job, whatever else is waiting;
 *  - the sweep share is first in first out, and the sweep walks the index in insertion order with a cursor
 *    ([sweepOnce]), so every record is offered once per round trip, no record twice before all others once.
 *
 * With one job taking at most about five Electrum calls (about `c = 5` s at one call per second), at most `U + S`
 * other records stand before a real one (`U` unproven places in the index, `S` the sweep share), and the bound is
 * `W <= (U + S) * 3c + sweep interval`, with the production values (8 000 + 1 024 records) about 38 hours at the very
 * worst; a typical wait is minutes. It assumes that the servers answer within the rate limit (a slow server
 * stretches `c`, up to the job timeout), that the record entered through the gossip intake (records from
 * [LtrGossip.announce] or a restore do not), and that the record is not evicted before: an unproven record lives about
 * `(U - burst) / intake rate`, about 44 hours. Lock order: the index's lock comes before this class's lock, never the
 * other way round (the index asks [statusOf] while it holds its lock).
 */
class OnChainProofVerifier internal constructor(
    private val rpcFactory: () -> ElectrumRpc?,
    private val mode: ElectrumMode,
    private val serverCount: Int,
    private val store: ChainVerificationStore?,
    private val clockMillis: () -> Long,
    private val dispatcher: CoroutineDispatcher,
    private val limits: VerifierLimits,
    private val rateLimiter: TokenBucket,
    private val floorTarget: BigInteger,
    private val sleeper: suspend (Long) -> Unit = { delay(it) },
    private val random: Random = Random(),
    /** Budget for new, still unproven on-chain outpoints arriving by gossip; the excess waits for the sweep. */
    private val gossipBudget: TokenBucket = TokenBucket(capacity = 256, perSecond = 5.0),
) : LtrProofStatusProvider,
    AutoCloseable {
    /** What the (authenticated) transaction says, plus where it was proven to be. */
    private class Evidence(
        val outputs: List<Pair<Long, ByteArray>>,
    ) {
        var blockTime: Long? = null
    }

    private class Work(
        var firstSeen: Long,
        val payer: Secp256k1PublicKey,
    ) {
        val candidates = LinkedHashMap<LtrContentId, LtrRecord>()
        var evidence: Evidence? = null

        /** Epoch millis of the next attempt, `null` while queued fresh or when nothing is scheduled. */
        var nextAt: Long? = null
        var queued = false
        var failures = 0
        var notFound = 0

        /**
         * Indexes of the DISTINCT servers that gave a negative answer (not confirmed, not found, too few headers) in a
         * row; such answers carry no proof of work. A record only expires once every configured server is in this set,
         * so one lagging or lying server cannot expire a genuine record, however often the connect loop falls back
         * to it. Any other answer clears the set.
         */
        val negativeServers = HashSet<Int>()
    }

    private sealed interface Inclusion {
        data class Proven(
            val blockTime: Long,
        ) : Inclusion

        data class Unconfirmed(
            val confirmations: Int,
        ) : Inclusion

        object NotFound : Inclusion

        object BelowFloor : Inclusion

        object HistoryTooLarge : Inclusion
    }

    private class Lie : ElectrumRpcException("Electrum server sent an inconsistent answer")

    private val lock = Any()
    private val statuses = StatusMap(limits.maxStatuses)
    private val winners = bounded<Outpoint, LtrRecord>(limits.maxStatuses)
    private val winnerIds = bounded<Outpoint, LtrContentId>(limits.maxStatuses)

    /** Outpoint to epoch millis at which it was forgotten without ever being fetched or found. */
    private val forgotten = bounded<Outpoint, Long>(limits.maxStatuses)
    private val work = LinkedHashMap<Outpoint, Work>()

    /** Per payer, how many entries of [work] have no evidence yet; kept in step by [addWork], [removeWork], [setEvidence]. */
    private val unprovenByPayer = HashMap<Secp256k1PublicKey, Int>()
    private val freshGossip = ArrayDeque<Outpoint>()
    private val freshSweep = ArrayDeque<Outpoint>()
    private val gossipCap: Int =
        (limits.maxQueuedOutpoints * limits.gossipQueueShare).toInt().coerceIn(1, limits.maxQueuedOutpoints - 1)
    private val sweepCap: Int = limits.maxQueuedOutpoints - gossipCap

    /** Which class [pick] serves next: 0 due retries, 1 gossip arrivals, 2 the sweep share. */
    private var nextClass = 0

    /** Content id of the record the last sweep stopped after; the next sweep goes on behind it. */
    private var sweepCursor: LtrContentId? = null
    private var lastErrorClass: String? = null

    private val scope = CoroutineScope(SupervisorJob() + dispatcher)
    private val wake = Channel<Unit>(Channel.CONFLATED)

    @Volatile
    private var client: ElectrumRpc? = null

    @Volatile
    private var closed = false

    private val usable: Boolean get() = mode == ElectrumMode.CLEARNET || mode == ElectrumMode.SOCKS

    init {
        require(limits.maxQueuedOutpoints >= 2) { "maxQueuedOutpoints must be at least 2" }
        require(limits.gossipQueueShare > 0.0 && limits.gossipQueueShare < 1.0) {
            "gossipQueueShare must lie strictly between 0 and 1"
        }
        store?.load()?.forEach { result ->
            val blockConfirmations =
                if (result.reason == ProofCheckReason.VERIFIED_ONCHAIN) MIN_CONFIRMATIONS else null
            statuses[result.contentId] = ProofStatus(result.reason, blockConfirmations)
            if (result.reason == ProofCheckReason.VERIFIED_ONCHAIN) winnerIds[result.outpoint] = result.contentId
        }
    }

    override fun statusOf(record: LtrRecord): ProofStatus {
        if (record.proof !is OnChainProof) return ProofStatus(ProofCheckReason.LIGHTNING)
        return when (mode) {
            ElectrumMode.NONE -> ProofStatus(ProofCheckReason.NO_SERVER_CONFIGURED)
            ElectrumMode.BLOCKED_BY_ANONYMITY -> ProofStatus(ProofCheckReason.ANONYMITY_MODE)
            else -> {
                val id = LtrContentId(record.contentId())
                synchronized(lock) { statuses[id] } ?: ProofStatus(ProofCheckReason.PENDING)
            }
        }
    }

    /** Never blocks on I/O. Ignores Lightning records and, without a usable server, everything. */
    fun enqueue(record: LtrRecord) {
        enqueue(record, mayEvict = true)
    }

    private enum class Outcome { ADMITTED, SKIPPED, SHARE_FULL }

    /**
     * [mayEvict] is `true` for records that just arrived by gossip and `false` for the periodic sweep: the sweep
     * only fills free places and skips outpoints it had to forget a short while ago. Otherwise a flood of free
     * records, re-offered by every sweep, would keep pushing real payments out of the queue again and again.
     */
    private fun enqueue(
        record: LtrRecord,
        mayEvict: Boolean,
    ): Outcome {
        val proof = record.proof as? OnChainProof ?: return Outcome.SKIPPED
        if (!usable || closed) return Outcome.SKIPPED
        val outpoint = Outpoint(proof.btcTxid.toHexString(), proof.outputIndex)
        val id = LtrContentId(record.contentId())
        val outcome =
            synchronized(lock) {
                val status = statuses[id]
                if (status != null && status.reason in FINAL_REASONS) {
                    if (status.reason == ProofCheckReason.VERIFIED_ONCHAIN && winners.put(outpoint, record) == null) {
                        // rivals that waited for the known winner can now be compared with it
                        work[outpoint]?.takeIf { it.evidence?.blockTime != null }?.let { resolve(outpoint, it) }
                    }
                    return@synchronized Outcome.SKIPPED
                }
                var item = work[outpoint]
                if (item == null) {
                    if (mayEvict) {
                        // checked first: a refusal per payer must not cost a budget token
                        if (unprovenOfPayer(record.payer) >= limits.maxUnprovenPerPayer) {
                            statuses[id] = ProofStatus(ProofCheckReason.QUEUE_FULL)
                            return@synchronized Outcome.SKIPPED
                        }
                        // an arrival flood cannot even churn the gossip share faster than the budget allows; the excess
                        // is only remembered as QUEUE_FULL and offered again by the sweep
                        if (gossipBudget.tryTake() != 0L) {
                            if (status == null) statuses[id] = ProofStatus(ProofCheckReason.QUEUE_FULL)
                            return@synchronized Outcome.SKIPPED
                        }
                    } else {
                        val forgottenAt = forgotten[outpoint]
                        if (forgottenAt != null &&
                            clockMillis() - forgottenAt < limits.forgottenCooldownSeconds * 1000
                        ) {
                            if (status == null) statuses[id] = ProofStatus(ProofCheckReason.QUEUE_FULL)
                            return@synchronized Outcome.SKIPPED
                        }
                        if (freshSweep.size >= sweepCap) {
                            if (status == null || status.reason == ProofCheckReason.PENDING) {
                                statuses[id] = ProofStatus(ProofCheckReason.QUEUE_FULL)
                            }
                            return@synchronized Outcome.SHARE_FULL
                        }
                    }
                    // one key cannot fill the queue with outpoints that were never fetched; the sweep offers them again
                    if (unprovenOfPayer(record.payer) >= limits.maxUnprovenPerPayer) {
                        statuses[id] = ProofStatus(ProofCheckReason.QUEUE_FULL)
                        return@synchronized Outcome.SKIPPED
                    }
                    // a full gossip share evicts a random gossip-admitted entry instead of refusing the newcomer; entries
                    // admitted by the sweep sit in [freshSweep], which gossip never evicts from, so a continuous flood
                    // cannot shut the sweep out
                    if (mayEvict && freshGossip.size >= gossipCap) evictRandomGossipFresh()
                    item = Work(clockMillis() / 1000, record.payer)
                    item.queued = true
                    addWork(outpoint, item)
                    (if (mayEvict) freshGossip else freshSweep).addLast(outpoint)
                    evictWork()
                } else if (id in item.candidates) {
                    return@synchronized Outcome.SKIPPED
                }
                if (item.candidates.size >= limits.maxCandidatesPerOutpoint && !makeRoom(item, record)) {
                    // must not be one of FINAL_REASONS: the sweep offers the record again once a place is free
                    statuses[id] = ProofStatus(ProofCheckReason.QUEUE_FULL)
                    return@synchronized Outcome.SKIPPED
                }
                item.candidates[id] = record
                val current = statuses[id]?.reason
                if (current == null || current == ProofCheckReason.QUEUE_FULL) {
                    statuses[id] = ProofStatus(ProofCheckReason.PENDING)
                }
                if (item.evidence?.blockTime != null) {
                    resolve(outpoint, item)
                } else if (!item.queued && item.nextAt == null) {
                    item.nextAt = clockMillis()
                }
                Outcome.ADMITTED
            }
        if (outcome == Outcome.ADMITTED) wake.trySend(Unit)
        return outcome
    }

    private fun unprovenOfPayer(payer: Secp256k1PublicKey): Int = unprovenByPayer[payer] ?: 0

    private fun adjustUnproven(
        payer: Secp256k1PublicKey,
        delta: Int,
    ) {
        val next = (unprovenByPayer[payer] ?: 0) + delta
        if (next > 0) unprovenByPayer[payer] = next else unprovenByPayer.remove(payer)
    }

    /** Under [lock]. */
    private fun addWork(
        outpoint: Outpoint,
        item: Work,
    ) {
        work.put(outpoint, item)?.let { if (it.evidence == null) adjustUnproven(it.payer, -1) }
        if (item.evidence == null) adjustUnproven(item.payer, 1)
    }

    /** Under [lock]. */
    private fun removeWork(outpoint: Outpoint): Work? =
        work.remove(outpoint)?.also { if (it.evidence == null) adjustUnproven(it.payer, -1) }

    /** Under [lock]; [item] may already have been dropped while a job was running, then only the field changes. */
    private fun setEvidence(
        outpoint: Outpoint,
        item: Work,
        evidence: Evidence?,
    ) {
        val wasUnproven = item.evidence == null
        item.evidence = evidence
        if (work[outpoint] === item && wasUnproven != (evidence == null)) {
            adjustUnproven(item.payer, if (evidence == null) 1 else -1)
        }
    }

    /**
     * Offers the records of [records] (see [enqueue]), which must be in a stable order such as the index's insertion
     * order, one round trip at most: it goes on behind the record the previous sweep stopped at and wraps around, so
     * that every record is offered once before any is offered twice. The sweep stops when the sweep share is full;
     * the next one starts with the record that did not fit. (A shuffled order would give every record a fresh chance
     * each time, but no guarantee that a given one is ever reached.)
     */
    internal fun sweepOnce(records: List<LtrRecord>) {
        if (records.isEmpty()) return
        val cursor = synchronized(lock) { sweepCursor }
        val first = cursor?.let { id -> records.indexOfFirst { LtrContentId(it.contentId()) == id } }?.plus(1) ?: 0
        var previous: LtrRecord? = if (first > 0) records[first - 1] else null
        for (step in records.indices) {
            val record = records[(first + step) % records.size]
            if (enqueue(record, mayEvict = false) == Outcome.SHARE_FULL) break
            previous = record
        }
        synchronized(lock) { sweepCursor = previous?.let { LtrContentId(it.contentId()) } ?: sweepCursor }
    }

    /** Starts the worker and a periodic sweep over [sweep]. Does nothing without a usable server. */
    fun start(sweep: () -> List<LtrRecord>) {
        if (!usable || closed) return
        // before the worker starts, so that every rival of a payment is known when it is first checked
        runSweep(sweep)
        scope.launch(Dispatchers.Default) {
            while (isActive) {
                delay(limits.sweepIntervalMillis)
                runSweep(sweep)
            }
        }
        scope.launch {
            while (isActive) {
                val worked =
                    try {
                        runDueJob()
                    } catch (e: RuntimeException) {
                        logger.warn { "on-chain verification job failed (${e.javaClass.simpleName})" }
                        false
                    }
                if (!worked) withTimeoutOrNull(1_000) { wake.receive() }
            }
        }
    }

    private fun runSweep(sweep: () -> List<LtrRecord>) {
        try {
            // the index's lock is taken (and released) inside sweep(), before this class's lock: see the lock order
            sweepOnce(sweep())
            store?.flush()
        } catch (e: RuntimeException) {
            logger.warn { "on-chain verification sweep failed (${e.javaClass.simpleName})" }
        }
    }

    /** Processes one due outpoint; `false` if there was none. The worker's step, also used by tests. */
    internal suspend fun runDueJob(): Boolean {
        val outpoint = pick() ?: return false
        process(outpoint)
        store?.flush()
        return true
    }

    internal fun trackedOutpoints(): Int = synchronized(lock) { work.size }

    fun snapshot(): VerifierStatus =
        synchronized(lock) {
            val now = clockMillis()
            val due = work.values.count { it.nextAt?.let { at -> at <= now } == true }
            VerifierStatus(mode, serverCount, freshGossip.size + freshSweep.size + due, lastErrorClass)
        }

    override fun close() {
        closed = true
        val jobs: List<Job> =
            scope.coroutineContext.job.children
                .toList()
        scope.cancel()
        client?.close()
        runBlocking { withTimeoutOrNull(2_000) { jobs.joinAll() } }
        store?.flush()
    }

    private fun pick(): Outpoint? =
        synchronized(lock) {
            if (!usable || closed) return null
            val now = clockMillis()
            val due =
                work.entries
                    .filter { it.value.nextAt?.let { at -> at <= now } == true }
                    .minByOrNull { it.value.nextAt!! }
                    ?.key
            // Strict rotation between the three kinds of work, an empty kind being skipped: a flood in one of them
            // cannot starve the others, and the sweep share is served at least every third job.
            var chosen: Outpoint? = null
            for (step in 0 until 3) {
                val kind = (nextClass + step) % 3
                chosen =
                    when (kind) {
                        0 -> due
                        // random, not first in first out: the gossip share is evicted at random anyway
                        1 -> if (freshGossip.isEmpty()) null else freshGossip.removeAt(random.nextInt(freshGossip.size))
                        // first in first out: nothing admitted before a record can be admitted again before it
                        else -> freshSweep.removeFirstOrNull()
                    }
                if (chosen != null) {
                    nextClass = (kind + 1) % 3
                    break
                }
            }
            chosen?.let { work[it] }?.let {
                it.queued = false
                it.nextAt = null
            }
            chosen
        }

    private suspend fun process(outpoint: Outpoint) {
        val item = synchronized(lock) { work[outpoint] } ?: return
        if (synchronized(lock) { item.candidates.isEmpty() }) return
        val timedOut = AtomicBoolean(false)
        val rpc = ensureClient()
        val jobToken = rpc?.beginJob()
        val watchdog =
            scope.launch(Dispatchers.Default) {
                delay(limits.jobTimeoutMillis)
                timedOut.set(true)
                if (jobToken != null) rpc?.cancelJob(jobToken)
            }
        try {
            val txid = outpoint.txidHex.hexToBytes()
            val fresh = item.evidence == null
            val evidence = item.evidence ?: fetchEvidence(outpoint, item, txid, timedOut) ?: return
            synchronized(lock) {
                setEvidence(outpoint, item, evidence)
                setProvisional(outpoint, item, evidence)
            }
            val inclusion = proveInclusion(outpoint, txid, evidence, timedOut, fresh)
            // An unauthenticated negative answer: ask the next server next time (see Work.negativeServers).
            val negative = inclusion is Inclusion.Unconfirmed || inclusion == Inclusion.NotFound
            val answeredBy = client?.currentServerIndex ?: 0
            if (negative) client?.dropConnection()
            synchronized(lock) { apply(outpoint, item, evidence, inclusion, answeredBy) }
        } catch (e: TxNotFoundException) {
            val answeredBy = client?.currentServerIndex ?: 0
            client?.dropConnection()
            synchronized(lock) { apply(outpoint, item, item.evidence, Inclusion.NotFound, answeredBy) }
        } catch (e: Lie) {
            // the transaction came from this liar too: fetch it again from the next server
            synchronized(lock) { setEvidence(outpoint, item, null) }
            failed(outpoint, item, e)
        } catch (e: RuntimeException) {
            failed(outpoint, item, e)
        } catch (e: StackOverflowError) {
            failed(outpoint, item, e)
        } finally {
            watchdog.cancel()
        }
    }

    /** The client, created on first use; the watchdog needs it before the first call of a job. */
    private fun ensureClient(): ElectrumRpc? = client ?: rpcFactory()?.also { client = it }

    private suspend fun <T> call(
        timedOut: AtomicBoolean,
        block: (ElectrumRpc) -> T,
    ): T {
        while (true) {
            val wait = rateLimiter.tryTake()
            if (wait == 0L) break
            sleeper(wait)
        }
        if (timedOut.get() || closed) throw ElectrumRpcException("verification timed out")
        val rpc = ensureClient() ?: throw ElectrumRpcException("no Electrum client")
        val result = block(rpc)
        if (timedOut.get()) throw ElectrumRpcException("verification timed out")
        return result
    }

    /** `null` if the transaction settles every candidate on its own (ambiguous size). */
    private suspend fun fetchEvidence(
        outpoint: Outpoint,
        item: Work,
        txid: ByteArray,
        timedOut: AtomicBoolean,
    ): Evidence? {
        val raw = call(timedOut) { it.rawTransaction(txid) }
        // asked by txid: anything that does not parse back to that txid is the server's fault
        val tx =
            try {
                Transaction.read(raw)
            } catch (e: Exception) {
                throw Lie()
            }
        if (!MessageDigest.isEqual(tx.hash.value.toByteArray(), txid)) throw Lie()
        val stripped = tx.copy(txIn = tx.txIn.map { it.copy(witness = ScriptWitness.empty) })
        if (Transaction.write(stripped).size == AMBIGUOUS_TX_SIZE) {
            synchronized(lock) {
                item.candidates.keys.toList().forEach {
                    finish(outpoint, item, it, ProofCheckReason.INVALID_TRANSACTION, 0)
                }
            }
            return null
        }
        return Evidence(tx.txOut.map { it.amount.toLong() to it.publicKeyScript.toByteArray() })
    }

    private suspend fun proveInclusion(
        outpoint: Outpoint,
        txid: ByteArray,
        evidence: Evidence,
        timedOut: AtomicBoolean,
        freshEvidence: Boolean,
    ): Inclusion {
        // The history of the script actually paid lists the transaction; an OP_RETURN script is not indexed.
        val claimed =
            evidence.outputs
                .getOrNull(outpoint.vout)
                ?.second
                ?.takeUnless { it.isOpReturn() }
        val script =
            claimed
                ?: evidence.outputs.firstOrNull { !it.second.isOpReturn() }?.second
                ?: evidence.outputs.firstOrNull()?.second
                ?: throw Lie()
        val scriptHash = BitcoinAddressDerivation.electrumScriptHashOfScript(script)
        val history =
            try {
                call(timedOut) { it.scriptHashHistory(scriptHash) }
            } catch (e: HistoryTooLargeException) {
                return Inclusion.HistoryTooLarge
            }
        val entry =
            history.firstOrNull { it.txidInternal.contentEquals(txid) }
                // the same server has just served the raw transaction: leaving it out of the history is a lie
                ?: if (freshEvidence) throw Lie() else return Inclusion.NotFound
        val height = entry.height
        if (height <= 0) return Inclusion.Unconfirmed(0)
        val merkle = call(timedOut) { it.transactionMerkle(txid, height) }
        if (merkle.blockHeight != height) throw Lie()
        val raw = call(timedOut) { it.blockHeaders(height, MIN_CONFIRMATIONS) }
        if (raw.isEmpty() || raw.size > MIN_CONFIRMATIONS || raw.any { it.size != 80 }) throw Lie()
        val headers = raw.map { BlockHeaders.parse(it) }
        headers.forEachIndexed { i, header ->
            if (!BlockHeaders.meetsOwnTarget(header)) throw Lie()
            if (i > 0 && !header.prevHashInternal.contentEquals(BlockHeaders.hashInternal(headers[i - 1]))) {
                throw Lie()
            }
        }
        val root =
            try {
                MerkleVerifier.rootFor(txid, merkle.pos, merkle.branchInternal)
            } catch (e: IllegalArgumentException) {
                throw Lie()
            }
        if (!root.contentEquals(headers[0].merkleRootInternal)) throw Lie()
        // The branch must be exactly as deep as the block's real merkle tree, otherwise a 64-byte transaction
        // could present an inner node as a leaf (CVE-2017-12842). The coinbase sits at position 0, so its branch
        // length is the tree depth; it has to lead to the same root.
        val coinbase = call(timedOut) { it.coinbaseProof(height) }
        val coinbaseRoot =
            try {
                MerkleVerifier.rootFor(coinbase.txidInternal, 0, coinbase.branchInternal)
            } catch (e: IllegalArgumentException) {
                throw Lie()
            }
        if (!coinbaseRoot.contentEquals(headers[0].merkleRootInternal)) throw Lie()
        if (coinbase.branchInternal.size != merkle.branchInternal.size) throw Lie()
        if (headers.any { !BlockHeaders.checkPow(it, floorTarget) }) return Inclusion.BelowFloor
        if (headers.size < MIN_CONFIRMATIONS) return Inclusion.Unconfirmed(headers.size)
        return Inclusion.Proven(headers[0].time)
    }

    /** The checks that only need the transaction; `null` if they pass. */
    private fun transactionFault(
        record: LtrRecord,
        evidence: Evidence,
    ): ProofCheckReason? {
        val proof = record.proof as OnChainProof
        val (amountSat, script) =
            evidence.outputs.getOrNull(proof.outputIndex) ?: return ProofCheckReason.BAD_OUTPUT_INDEX
        if (!script.contentEquals(OnChainCommitment.paymentScriptPubKey(record.viewId))) {
            return ProofCheckReason.WRONG_RECIPIENT
        }
        val bindings =
            evidence.outputs.map { it.second }.filter {
                it.size >= BINDING_PREFIX.size &&
                    it.copyOfRange(0, BINDING_PREFIX.size).contentEquals(BINDING_PREFIX)
            }
        if (bindings.size != 1) return ProofCheckReason.MISSING_BINDING
        val expected =
            OnChainCommitment.opReturnScript(
                OnChainCommitment.payload(record.cid, record.viewId, record.payer, record.nonce),
            )
        if (!MessageDigest.isEqual(bindings.single(), expected)) return ProofCheckReason.BINDING_MISMATCH
        val paidMsat = runCatching { Math.multiplyExact(amountSat, 1_000L) }.getOrNull()
        if (amountSat < 0 || paidMsat == null || record.initialValueMsat > paidMsat) {
            return ProofCheckReason.AMOUNT_EXCEEDS_PAYMENT
        }
        return null
    }

    /** Under [lock]: shows what the transaction alone already says, without making it final. */
    private fun setProvisional(
        outpoint: Outpoint,
        item: Work,
        evidence: Evidence,
    ) {
        for ((id, record) in item.candidates) {
            transactionFault(record, evidence)?.let { statuses[id] = ProofStatus(it) }
        }
        logger.debug { "checking inclusion of ${outpoint.preview()}" }
    }

    /** Under [lock]. */
    private fun apply(
        outpoint: Outpoint,
        item: Work,
        evidence: Evidence?,
        inclusion: Inclusion,
        answeredBy: Int,
    ) {
        val now = clockMillis()
        val age = now / 1000 - item.firstSeen
        if (inclusion !is Inclusion.NotFound) item.failures = 0
        if (inclusion is Inclusion.Unconfirmed || inclusion == Inclusion.NotFound) {
            item.negativeServers.add(answeredBy)
        } else {
            item.negativeServers.clear()
        }
        val everyServerSaidNo = item.negativeServers.size >= maxOf(1, serverCount)

        fun waiting(): List<LtrContentId> =
            item.candidates
                .filter { evidence == null || transactionFault(it.value, evidence) == null }
                .keys
                .toList()

        when (inclusion) {
            is Inclusion.Proven -> {
                evidence!!.blockTime = inclusion.blockTime
                resolve(outpoint, item)
            }
            is Inclusion.Unconfirmed -> {
                if (age >= limits.unconfirmedExpirySeconds && everyServerSaidNo) {
                    expire(outpoint, item)
                } else {
                    waiting().forEach {
                        statuses[it] = ProofStatus(ProofCheckReason.UNCONFIRMED, inclusion.confirmations)
                    }
                    item.nextAt = now + jitter(limits.unconfirmedRetrySeconds)
                }
            }
            Inclusion.NotFound -> {
                if (age >= limits.notFoundExpirySeconds && everyServerSaidNo) {
                    expire(outpoint, item)
                } else {
                    waiting().forEach { statuses[it] = ProofStatus(ProofCheckReason.TX_NOT_FOUND) }
                    val delaySeconds =
                        doubled(limits.notFoundBaseSeconds, item.notFound++, limits.notFoundMaxSeconds)
                    item.nextAt = now + jitter(delaySeconds)
                    if (evidence == null) dropOldestNotFound(outpoint)
                }
            }
            Inclusion.BelowFloor, Inclusion.HistoryTooLarge -> {
                val reason =
                    if (inclusion == Inclusion.BelowFloor) {
                        ProofCheckReason.DIFFICULTY_FLOOR
                    } else {
                        ProofCheckReason.HISTORY_TOO_LARGE
                    }
                item.candidates.keys.forEach { statuses[it] = ProofStatus(reason) }
                item.nextAt = now + jitter(limits.unprovableRetrySeconds)
            }
        }
    }

    private fun expire(
        outpoint: Outpoint,
        item: Work,
    ) {
        item.candidates.keys
            .toList()
            .forEach { finish(outpoint, item, it, ProofCheckReason.EXPIRED, 0) }
    }

    /** Under [lock], once the transaction is proven to be in the chain: settles every candidate. */
    private fun resolve(
        outpoint: Outpoint,
        item: Work,
    ) {
        val evidence = item.evidence ?: return
        val blockTime = evidence.blockTime ?: return
        val passing = LinkedHashMap<LtrContentId, LtrRecord>()
        for ((id, record) in item.candidates.toList()) {
            val fault =
                transactionFault(record, evidence)
                    ?: ProofCheckReason.TIMESTAMP_AFTER_CONFIRMATION.takeIf {
                        record.timestampSeconds > blockTime + MAX_SECONDS_AFTER_BLOCK
                    }
            if (fault == null) passing[id] = record else finish(outpoint, item, id, fault, blockTime)
        }
        item.nextAt = null
        if (passing.isEmpty()) return
        val known = winners[outpoint]
        val knownId = known?.let { LtrContentId(it.contentId()) }
        val storedId = winnerIds[outpoint]
        if (storedId != null && storedId != knownId && storedId !in passing) {
            // the payment is spent by a record not seen in this run: nobody else gets it (yet)
            passing.keys.forEach { statuses[it] = ProofStatus(ProofCheckReason.DUPLICATE_PAYMENT) }
            return
        }
        val contenders = passing.values + listOfNotNull(known)
        val best = contenders.minWith(::compareRivals)
        val bestId = LtrContentId(best.contentId())
        winners[outpoint] = best
        winnerIds[outpoint] = bestId
        if (knownId != null && knownId != bestId) {
            finish(outpoint, item, knownId, ProofCheckReason.DUPLICATE_PAYMENT, blockTime)
        }
        for (id in passing.keys.toList()) {
            if (id != bestId) finish(outpoint, item, id, ProofCheckReason.DUPLICATE_PAYMENT, blockTime)
        }
        finish(outpoint, item, bestId, ProofCheckReason.VERIFIED_ONCHAIN, blockTime)
    }

    private fun compareRivals(
        a: LtrRecord,
        b: LtrRecord,
    ): Int {
        val byTime = a.timestampSeconds.compareTo(b.timestampSeconds)
        if (byTime != 0) return byTime
        return java.util.Arrays.compareUnsigned(LtrRecordCodec.encode(a), LtrRecordCodec.encode(b))
    }

    /** Under [lock]: a final result. */
    private fun finish(
        outpoint: Outpoint,
        item: Work,
        id: LtrContentId,
        reason: ProofCheckReason,
        blockTime: Long,
    ) {
        item.candidates.remove(id)
        val confirmations = if (reason == ProofCheckReason.VERIFIED_ONCHAIN) MIN_CONFIRMATIONS else null
        statuses[id] = ProofStatus(reason, confirmations)
        store?.put(StoredResult(outpoint, id, id.toHex(), reason, blockTime))
    }

    private fun failed(
        outpoint: Outpoint,
        item: Work,
        error: Throwable,
    ) {
        client?.dropConnection()
        synchronized(lock) {
            lastErrorClass = error.javaClass.simpleName
            val delaySeconds = doubled(limits.failureBaseSeconds, item.failures++, limits.failureMaxSeconds)
            item.nextAt = clockMillis() + jitter(delaySeconds)
            for (id in item.candidates.keys) {
                val current = statuses[id]?.reason
                if (current == null ||
                    current == ProofCheckReason.PENDING ||
                    current == ProofCheckReason.QUEUE_FULL
                ) {
                    statuses[id] = ProofStatus(ProofCheckReason.SERVER_UNREACHABLE)
                }
            }
        }
        logger.debug { "on-chain check of ${outpoint.preview()} failed (${error.javaClass.simpleName}), will retry" }
    }

    /** With a full candidate list, a record that fits the transaction displaces one that does not. */
    private fun makeRoom(
        item: Work,
        record: LtrRecord,
    ): Boolean {
        val evidence = item.evidence ?: return false
        if (transactionFault(record, evidence) != null) return false
        val misfit =
            item.candidates.entries.firstOrNull { transactionFault(it.value, evidence) != null } ?: return false
        item.candidates.remove(misfit.key)
        return true
    }

    /**
     * Under [lock]: transactions nobody knows keep their retry slot only within [VerifierLimits.maxNotFoundOutpoints];
     * beyond it random ones of them (never [keep]) are forgotten, because the oldest are likely real payments, so free garbage cannot crowd out real payments that
     * are merely not propagated yet. A forgotten record shows TX_NOT_FOUND and is offered again by the next sweep.
     */
    private fun dropOldestNotFound(keep: Outpoint) {
        val unknown = work.entries.filter { it.value.evidence == null && it.value.notFound > 0 && !it.value.queued }
        var excess = unknown.size - limits.maxNotFoundOutpoints
        if (excess <= 0) return
        for (entry in unknown.shuffled(random)) {
            if (excess <= 0) break
            if (entry.key == keep) continue
            removeWork(entry.key)
            forgotten[entry.key] = clockMillis()
            excess--
        }
    }

    /** Under [lock]: drops one random gossip-admitted outpoint that was queued but never fetched. */
    private fun evictRandomGossipFresh() {
        if (freshGossip.isEmpty()) return
        val victim = freshGossip.removeAt(random.nextInt(freshGossip.size))
        val dropped = removeWork(victim) ?: return
        for (candidate in dropped.candidates.keys) {
            if (statuses[candidate]?.reason == ProofCheckReason.PENDING) {
                statuses[candidate] = ProofStatus(ProofCheckReason.QUEUE_FULL)
            }
        }
    }

    private fun evictWork() {
        if (work.size <= limits.maxTrackedOutpoints) return
        val iterator = work.entries.iterator()
        while (work.size > limits.maxTrackedOutpoints && iterator.hasNext()) {
            val entry = iterator.next()
            if (!entry.value.queued) {
                if (entry.value.evidence == null) {
                    forgotten[entry.key] = clockMillis()
                    adjustUnproven(entry.value.payer, -1)
                }
                iterator.remove()
            }
        }
    }

    private fun doubled(
        base: Long,
        attempt: Int,
        max: Long,
    ): Long = minOf(max, base shl minOf(attempt, 20))

    /** [seconds] in milliseconds, plus or minus 20 percent. */
    private fun jitter(seconds: Long): Long = (seconds * 1000 * (0.8 + 0.4 * random.nextDouble())).toLong()

    companion object {
        /**
         * The production verifier. [stateFile] keeps final results across restarts. In anonymity mode without a
         * SOCKS proxy or [allowClearnetInAnonymity], or without servers, it never opens a connection.
         */
        fun create(
            servers: List<ElectrumServerConfig>,
            socks: SocksProxyConfig?,
            anonymityActive: Boolean,
            allowClearnetInAnonymity: Boolean,
            stateFile: Path?,
        ): OnChainProofVerifier {
            val mode = ElectrumTransportPolicy.resolveMode(servers, socks, anonymityActive, allowClearnetInAnonymity)
            return OnChainProofVerifier(
                rpcFactory = { BoundedElectrumClient(servers, socks) },
                mode = mode,
                serverCount = servers.size,
                store = stateFile?.let { ChainVerificationStore(it) },
                clockMillis = System::currentTimeMillis,
                dispatcher = Dispatchers.IO.limitedParallelism(1),
                limits = VerifierLimits(),
                rateLimiter = TokenBucket(),
                floorTarget = DIFFICULTY_FLOOR_TARGET,
            )
        }
    }
}

/**
 * Results per record, in two separately bounded parts: a verified result stands for a real on-chain fee, so a flood
 * of cheap negative or pending results can never push it out (it would lose its weight until the next check).
 * Not thread-safe; used under [OnChainProofVerifier]'s lock.
 */
private class StatusMap(
    max: Int,
) {
    private val verified = bounded<LtrContentId, ProofStatus>(max)
    private val other = bounded<LtrContentId, ProofStatus>(max)

    operator fun get(id: LtrContentId): ProofStatus? = verified[id] ?: other[id]

    operator fun set(
        id: LtrContentId,
        status: ProofStatus,
    ) {
        verified.remove(id)
        other.remove(id)
        (if (status.reason == ProofCheckReason.VERIFIED_ONCHAIN) verified else other)[id] = status
    }
}

private fun <K, V> bounded(max: Int): LinkedHashMap<K, V> =
    object : LinkedHashMap<K, V>(16, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<K, V>): Boolean = size > max
    }

private fun ByteArray.isOpReturn(): Boolean = isNotEmpty() && this[0] == OP_RETURN

private fun ByteArray.toHexString(): String = joinToString("") { "%02x".format(it) }

private fun String.hexToBytes(): ByteArray =
    ByteArray(length / 2) { i -> substring(2 * i, 2 * i + 2).toInt(16).toByte() }
