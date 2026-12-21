package net.lapisphilosophorum.lapisnet.karma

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
import net.lapisphilosophorum.lapisnet.chain.CHECKPOINT_HEIGHT
import net.lapisphilosophorum.lapisnet.chain.CHECKPOINT_TIME
import net.lapisphilosophorum.lapisnet.chain.DIFFICULTY_FLOOR_TARGET
import net.lapisphilosophorum.lapisnet.chain.ElectrumLimits
import net.lapisphilosophorum.lapisnet.chain.ElectrumMode
import net.lapisphilosophorum.lapisnet.chain.ElectrumRpc
import net.lapisphilosophorum.lapisnet.chain.ElectrumRpcException
import net.lapisphilosophorum.lapisnet.chain.ElectrumServerConfig
import net.lapisphilosophorum.lapisnet.chain.ElectrumTransportPolicy
import net.lapisphilosophorum.lapisnet.chain.Header
import net.lapisphilosophorum.lapisnet.chain.HeaderChainChecks
import net.lapisphilosophorum.lapisnet.chain.HeaderWindowResult
import net.lapisphilosophorum.lapisnet.chain.MIN_CONFIRMATIONS
import net.lapisphilosophorum.lapisnet.chain.MerkleVerifier
import net.lapisphilosophorum.lapisnet.chain.SocksProxyConfig
import net.lapisphilosophorum.lapisnet.chain.TokenBucket
import net.lapisphilosophorum.lapisnet.chain.TxNotFoundException
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
import java.math.BigInteger
import java.nio.file.Path
import java.security.MessageDigest
import java.util.Random
import java.util.concurrent.atomic.AtomicBoolean

private val logger = KotlinLogging.logger {}

/** Size of a transaction that could be confused with an inner node of a merkle tree. */
private const val AMBIGUOUS_TX_SIZE = 64

/** Time of Bitcoin's genesis block: no block header may be older. */
private const val BITCOIN_GENESIS_TIME = 1_231_006_505L

/** Headers before the block of interest that the median-time-past rule needs. */
private const val MTP_WINDOW = 11

/** Tuning of [KarmaAnchorVerifier]; every number is a deliberate choice, see the class documentation. */
internal data class AnchorVerifierLimits(
    val maxQueuedJobs: Int = 1_024,
    /** Share of [maxQueuedJobs] that gossip arrivals may use (256); the rest is for the sweep. */
    val gossipQueueShare: Double = 0.25,
    val maxVerifiedGenesis: Int = 10_000,
    val maxVerifiedTips: Int = 4_096,
    val maxNegativeEntries: Int = 8_192,
    val maxOpenGenesisPerVoter: Int = 2,
    val maxOwnQueued: Int = 64,
    val jobTimeoutMillis: Long = 30_000,
    val sweepIntervalMillis: Long = 60_000,
    val rejectedBlockSeconds: Long = 24 * 3_600,
    val pendingRetrySeconds: Long = 600,
    val pendingMaxSeconds: Long = 6 * 3_600,
    val conflictRetrySeconds: Long = 3_600,
    val failureBaseSeconds: Long = 30,
    val failureMaxSeconds: Long = 3_600,
    val maxFutureSkewSeconds: Long = 7_200,
    val maxTipAfterVoteSeconds: Long = 7_200,
    val tipPlausibilitySecondsPerBlock: Long = 300,
    val tipPlausibilitySlackBlocks: Int = 2_016,
)

/** Numbers and enums only, for the status panel. */
data class AnchorVerifierStatus(
    val mode: ElectrumMode,
    val serverCount: Int,
    val queueLength: Int,
    val verifiedGenesisCount: Int,
    val verifiedTipCount: Int,
    val lastErrorClass: String?,
)

private sealed interface JobKey {
    fun line(): String
}

private data class GenesisKey(
    val voter: Secp256k1PublicKey,
    val height: Int,
    val txidHex: String,
) : JobKey {
    override fun line(): String = "G ${voter.bytes.hex()} $height $txidHex"
}

private data class TipKey(
    val height: Int,
) : JobKey {
    override fun line(): String = "T $height"
}

private enum class Kind { UNKNOWN, VERIFIED, PENDING, CONFLICTING, REJECTED, LOOKUP_FAILED }

private class Entry(
    var kind: Kind,
    val voter: Secp256k1PublicKey? = null,
) {
    var blockHashHex: String? = null
    var blockTime: Long = 0

    /** Epoch millis of the next attempt; `null` while queued fresh or when nothing is scheduled. */
    var nextAt: Long? = null
    var queued = false
    var failures = 0

    /** Counts towards the voter's open genesis keys (see [AnchorVerifierLimits.maxOpenGenesisPerVoter]). */
    var counted = false
}

/** Verified results and all others in two separately bounded LRU parts: a flood of cheap negative results cannot push a verified one out. */
private class Results<K>(
    maxVerified: Int,
    maxOther: Int,
    private val onDrop: (Entry) -> Unit,
) {
    val verified = bounded<K, Entry>(maxVerified) {}
    val other = bounded<K, Entry>(maxOther, onDrop)

    operator fun get(key: K): Entry? = verified[key] ?: other[key]

    fun set(
        key: K,
        entry: Entry,
    ) {
        verified.remove(key)
        other.remove(key)
        (if (entry.kind == Kind.VERIFIED) verified else other)[key] = entry
    }
}

private fun <K, V> bounded(
    max: Int,
    onDrop: (V) -> Unit,
): LinkedHashMap<K, V> =
    object : LinkedHashMap<K, V>(16, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<K, V>): Boolean {
            val drop = size > max
            if (drop) onDrop(eldest.value)
            return drop
        }
    }

/** What a check of one key found. */
private sealed interface Outcome {
    class Verified(
        val blockHashHex: String,
        val blockTime: Long,
    ) : Outcome

    object Pending : Outcome

    object Conflicting : Outcome

    object Rejected : Outcome

    class Failed(
        val errorClass: String,
    ) : Outcome
}

/** The proven block of a key and the block five after it, as a quorum member must see them too. */
private class Proof(
    val height: Int,
    val blockHash: ByteArray,
    val blockTime: Long,
    val endHash: ByteArray,
)

/** The server proved the claim wrong (or an answer is inconsistent). Never carries server text. */
private class Invalid : ElectrumRpcException("claim not provable")

/** The claim cannot be decided yet (too few confirmations). */
private class NotYet : ElectrumRpcException("not enough confirmations")

private enum class Lane { OWN, GOSSIP, SWEEP }

/**
 * Checks the [ChainAnchorClaim]s of Karma votes against the Bitcoin chain, off the gossip path: [enqueue] only
 * puts work into a bounded queue (a vote is never accepted or declined because of a chain lookup), one worker does
 * the network calls, and [stateOf] only reads what is known. Only [AnchorVerificationState.VERIFIED] votes are
 * worth Karma.
 *
 * A claim has two halves and each is checked on its own, once per key, however many votes share it:
 *  - **genesis** (`voter`, height, txid): the transaction (authenticated by its txid, not 64 bytes long) has an input
 *    with an empty `scriptSig` and the witness `[signature, voter public key]` that spends a P2WPKH output of
 *    exactly that key (the previous transaction is fetched and authenticated by its hash too), it sits in a block
 *    ([MerkleVerifier], with the depth cross-checked against the coinbase, CVE-2017-12842), and that block and the
 *    eleven before it and five after it form a linked run of headers with their own proof of work, steady `bits`
 *    and a time above the median time past. Six headers from the block make the confirmation.
 *  - **tip** (height): the run of headers around the claimed tip, which must be at least the checkpoint height, has
 *    proof of work at or above the difficulty floor in every header, plausible for its time, and six headers from
 *    the tip.
 *  Per vote, the rest: the tip block may not be more than two hours younger than the vote's timestamp, the genesis
 *  height may not be above the tip height, and a vote stamped more than two hours in the future is rejected.
 *
 * **Quorum.** One server runs the full check; every other configured server must give the same header hash for the
 * proven block and for the block five later, and at least two servers have to answer. A disagreement is
 * [AnchorVerificationState.CONFLICTING]. With one distinct server nothing is checked ([AnchorVerificationState.SINGLE_SOURCE]).
 * Servers are told apart by `host:port` only: one operator under two names would count twice.
 *
 * **What a server can do.** A lie that is caught (inconsistent answer, missing work) is
 * [AnchorVerificationState.REJECTED] and blocks the key for 24 hours; an unauthenticated "not found" is
 * [AnchorVerificationState.PENDING] and retried (never a verdict), an unreachable server
 * [AnchorVerificationState.LOOKUP_FAILED] with backoff. The headers are not tied to the real best chain beyond the
 * difficulty floor and the checkpoint, so two colluding servers can forge a genesis for a few cents: see the
 * architecture document, section "Trust in the server, and privacy".
 *
 * **Load.** Gossip arrivals pass a budget (2 per second, burst 256) and a share of 256 queue places; the sweep
 * (every minute, over every anchored vote of the index) walks the rest and covers restored votes and everything the
 * budget declined. A voter has at most two open genesis keys (a voter key costs nothing, so this is no defence
 * against many keys; the budget and the queue bounds are). [pick] rotates strictly between due retries, gossip
 * arrivals and the sweep share, and an own anchor goes first.
 *
 * Lock order: the vote index's lock comes before this class's lock; this class never calls into the index while it
 * holds its lock, and [enqueue] must be called outside the index's lock.
 */
class KarmaAnchorVerifier internal constructor(
    private val clients: List<ElectrumRpc>,
    private val mode: ElectrumMode,
    private val clockMillis: () -> Long,
    private val dispatcher: CoroutineDispatcher,
    private val limits: AnchorVerifierLimits,
    private val rateLimiters: List<TokenBucket>,
    private val floorTarget: BigInteger,
    private val minTipHeight: Int,
    private val checkpointTime: Long,
    private val store: KarmaAnchorStore?,
    private val sleeper: suspend (Long) -> Unit = { delay(it) },
    private val random: Random = Random(),
    private val gossipBudget: TokenBucket = TokenBucket(capacity = 256, perSecond = 2.0),
) : KarmaAnchorStatusProvider,
    AutoCloseable {
    private val lock = Any()
    private val genesis =
        Results<GenesisKey>(limits.maxVerifiedGenesis, limits.maxNegativeEntries) { dropped -> uncount(dropped) }
    private val tips = Results<TipKey>(limits.maxVerifiedTips, limits.maxNegativeEntries) { }
    private val openByVoter = HashMap<Secp256k1PublicKey, Int>()
    private val ownQueue = ArrayDeque<JobKey>()
    private val gossipQueue = ArrayDeque<JobKey>()
    private val sweepQueue = ArrayDeque<JobKey>()
    private val gossipCap: Int =
        (limits.maxQueuedJobs * limits.gossipQueueShare).toInt().coerceIn(1, limits.maxQueuedJobs - 1)
    private val sweepCap: Int = limits.maxQueuedJobs - gossipCap

    /** Which class [pick] serves next: 0 due retries, 1 gossip arrivals, 2 the sweep share. */
    private var nextClass = 0
    private var rotation = 0
    private var lastErrorClass: String? = null

    private val scope = CoroutineScope(SupervisorJob() + dispatcher)
    private val wake = Channel<Unit>(Channel.CONFLATED)

    @Volatile
    private var closed = false

    private val serverCount: Int get() = clients.size
    private val usable: Boolean get() =
        (mode == ElectrumMode.CLEARNET || mode == ElectrumMode.SOCKS) &&
            serverCount >= 2

    init {
        require(limits.maxQueuedJobs >= 2) { "maxQueuedJobs must be at least 2" }
        require(rateLimiters.size == clients.size) { "one rate limiter per server" }
        store?.load()?.forEach { restore(it) }
    }

    private fun restore(stored: StoredAnchor) {
        val parts = stored.key.split(' ')
        try {
            val entry =
                Entry(Kind.VERIFIED).also {
                    it.blockHashHex = stored.blockHashHex
                    it.blockTime = stored.blockTime
                }
            when (parts[0]) {
                "G" -> {
                    val voter = Secp256k1PublicKey(parts[1].unhex())
                    genesis.set(GenesisKey(voter, parts[2].toInt(), parts[3]), entry)
                }
                "T" -> tips.set(TipKey(parts[1].toInt()), entry)
            }
        } catch (e: RuntimeException) {
            logger.debug { "skipped a stored Karma anchor result (${e.javaClass.simpleName})" }
        }
    }

    // ------------------------------------------------------------------------------------------ reading

    override fun stateOf(vote: KarmaVote): AnchorVerificationState {
        val claim = vote.timeAnchor as? ChainAnchorClaim ?: return AnchorVerificationState.NO_ANCHOR
        return stateOfClaim(vote.voter, claim, vote.timestampSeconds)
    }

    /** Like [stateOf] for a claim that is not (yet) part of a signed vote, stamped [timestampSeconds]. */
    fun stateOfClaim(
        voter: Secp256k1PublicKey,
        claim: ChainAnchorClaim,
        timestampSeconds: Long,
    ): AnchorVerificationState {
        if (mode == ElectrumMode.NONE || mode == ElectrumMode.BLOCKED_BY_ANONYMITY || serverCount == 0) {
            return AnchorVerificationState.NOT_CHECKABLE
        }
        if (serverCount == 1) return AnchorVerificationState.SINGLE_SOURCE
        if (timestampSeconds > clockMillis() / 1000 + limits.maxFutureSkewSeconds) {
            return AnchorVerificationState.REJECTED_FUTURE
        }
        if (claim.tipHeightAtVote < minTipHeight) return AnchorVerificationState.NOT_CHECKABLE
        if (!tipPlausible(claim.tipHeightAtVote, timestampSeconds + limits.maxTipAfterVoteSeconds)) {
            return AnchorVerificationState.REJECTED
        }
        val genesisKey = GenesisKey(voter, claim.genesisBlockHeight, claim.genesisTxid.hex())
        val tipKey = TipKey(claim.tipHeightAtVote)
        val (g, t) =
            synchronized(lock) {
                val g = genesis[genesisKey]
                val t = tips[tipKey]
                Pair(g?.let { Snapshot(it.kind, it.blockTime) }, t?.let { Snapshot(it.kind, it.blockTime) })
            }
        val kinds = listOf(g?.kind ?: Kind.UNKNOWN, t?.kind ?: Kind.UNKNOWN)
        return when {
            Kind.REJECTED in kinds -> AnchorVerificationState.REJECTED
            Kind.CONFLICTING in kinds -> AnchorVerificationState.CONFLICTING
            Kind.LOOKUP_FAILED in kinds -> AnchorVerificationState.LOOKUP_FAILED
            kinds.any { it != Kind.VERIFIED } -> AnchorVerificationState.PENDING
            else -> {
                val tipTime = t!!.blockTime
                // Block timestamps are not monotonic (only MTP applies); heights are already ordered by the claim.
                if (tipTime > timestampSeconds + limits.maxTipAfterVoteSeconds) {
                    AnchorVerificationState.REJECTED
                } else {
                    AnchorVerificationState.VERIFIED
                }
            }
        }
    }

    private class Snapshot(
        val kind: Kind,
        val blockTime: Long,
    )

    private fun tipPlausible(
        tipHeight: Int,
        timeCeiling: Long,
    ): Boolean {
        val blocks = maxOf(0L, timeCeiling - checkpointTime) / limits.tipPlausibilitySecondsPerBlock
        return tipHeight.toLong() <= minTipHeight + blocks + limits.tipPlausibilitySlackBlocks
    }

    fun snapshot(): AnchorVerifierStatus =
        synchronized(lock) {
            val now = clockMillis()
            val due =
                (genesis.other.values + tips.other.values).count { it.nextAt?.let { at -> at <= now } == true }
            AnchorVerifierStatus(
                mode,
                serverCount,
                ownQueue.size + gossipQueue.size + sweepQueue.size + due,
                genesis.verified.size,
                tips.verified.size,
                lastErrorClass,
            )
        }

    // ------------------------------------------------------------------------------------------ admission

    /** Called for every vote that entered the index through gossip. Never blocks, never does I/O. */
    fun enqueue(vote: KarmaVote) {
        if (!usable || closed) return
        val claim = vote.timeAnchor as? ChainAnchorClaim ?: return
        // the budget only lowers the load: what it declines waits for the sweep
        if (gossipBudget.tryTake() != 0L) return
        admit(vote.voter, claim, vote.timestampSeconds, Lane.GOSSIP)
        wake.trySend(Unit)
    }

    /** This node's own claim, before its vote is sent: first in line, exempt from the gossip budget. */
    fun enqueueOwn(
        voter: Secp256k1PublicKey,
        claim: ChainAnchorClaim,
    ) {
        if (!usable || closed) return
        admit(voter, claim, clockMillis() / 1000, Lane.OWN)
        wake.trySend(Unit)
    }

    private fun admit(
        voter: Secp256k1PublicKey,
        claim: ChainAnchorClaim,
        timestampSeconds: Long,
        lane: Lane,
    ) {
        if (claim.tipHeightAtVote < minTipHeight) return
        if (timestampSeconds > clockMillis() / 1000 + limits.maxFutureSkewSeconds) return
        if (!tipPlausible(claim.tipHeightAtVote, timestampSeconds + limits.maxTipAfterVoteSeconds)) return
        val genesisKey = GenesisKey(voter, claim.genesisBlockHeight, claim.genesisTxid.hex())
        synchronized(lock) {
            if (genesis[genesisKey] == null) {
                val open = openByVoter[voter] ?: 0
                if (lane == Lane.OWN || open < limits.maxOpenGenesisPerVoter) {
                    if (room(lane)) {
                        val entry = Entry(Kind.UNKNOWN, voter).also { it.queued = true }
                        if (lane != Lane.OWN) {
                            entry.counted = true
                            openByVoter[voter] = open + 1
                        }
                        genesis.set(genesisKey, entry)
                        queueOf(lane).addLast(genesisKey)
                    }
                }
            }
            val tipKey = TipKey(claim.tipHeightAtVote)
            if (tips[tipKey] == null && room(lane)) {
                tips.set(tipKey, Entry(Kind.UNKNOWN).also { it.queued = true })
                queueOf(lane).addLast(tipKey)
            }
        }
    }

    private fun queueOf(lane: Lane): ArrayDeque<JobKey> =
        when (lane) {
            Lane.OWN -> ownQueue
            Lane.GOSSIP -> gossipQueue
            Lane.SWEEP -> sweepQueue
        }

    private fun room(lane: Lane): Boolean =
        when (lane) {
            Lane.OWN -> ownQueue.size < limits.maxOwnQueued
            Lane.GOSSIP -> gossipQueue.size < gossipCap
            Lane.SWEEP -> sweepQueue.size < sweepCap
        }

    private fun uncount(entry: Entry) {
        if (!entry.counted) return
        entry.counted = false
        val voter = entry.voter ?: return
        val left = (openByVoter[voter] ?: 1) - 1
        if (left <= 0) openByVoter.remove(voter) else openByVoter[voter] = left
    }

    internal fun sweepOnce(votes: List<KarmaVote>) {
        for (vote in votes) {
            val claim = vote.timeAnchor as? ChainAnchorClaim ?: continue
            admit(vote.voter, claim, vote.timestampSeconds, Lane.SWEEP)
        }
    }

    // ------------------------------------------------------------------------------------------ the worker

    /** Starts the worker and a periodic sweep over [sweep]. Does nothing without two usable servers. */
    fun start(sweep: () -> List<KarmaVote>) {
        if (!usable || closed) return
        // before the worker starts, so that votes restored from disk are known when the first job is picked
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
                        logger.warn { "Karma anchor verification job failed (${e.javaClass.simpleName})" }
                        false
                    }
                if (!worked) withTimeoutOrNull(1_000) { wake.receive() }
            }
        }
    }

    private fun runSweep(sweep: () -> List<KarmaVote>) {
        try {
            // the index's lock is taken (and released) inside sweep(), before this class's lock
            sweepOnce(sweep())
            store?.flush()
        } catch (e: RuntimeException) {
            logger.warn { "Karma anchor sweep failed (${e.javaClass.simpleName})" }
        }
    }

    /** Processes one due key; `false` if there was none. The worker's step, also used by tests. */
    internal suspend fun runDueJob(): Boolean {
        val key = pick() ?: return false
        process(key)
        store?.flush()
        return true
    }

    override fun close() {
        closed = true
        val jobs: List<Job> =
            scope.coroutineContext.job.children
                .toList()
        scope.cancel()
        clients.forEach { runCatching { it.close() } }
        runBlocking { withTimeoutOrNull(2_000) { jobs.joinAll() } }
        store?.flush()
    }

    private fun pick(): JobKey? =
        synchronized(lock) {
            if (!usable || closed) return null
            val now = clockMillis()
            var chosen: JobKey? = ownQueue.removeFirstOrNull()
            if (chosen == null) {
                // strict rotation between the three kinds of work, an empty kind being skipped: a flood in one
                // of them cannot starve the others
                for (step in 0 until 3) {
                    val kind = (nextClass + step) % 3
                    chosen =
                        when (kind) {
                            0 -> dueKey(now)
                            // random, not first in first out: the gossip share is declined at random anyway
                            1 ->
                                if (gossipQueue.isEmpty()) {
                                    null
                                } else {
                                    gossipQueue.removeAt(
                                        random.nextInt(gossipQueue.size),
                                    )
                                }
                            else -> sweepQueue.removeFirstOrNull()
                        }
                    if (chosen != null) {
                        nextClass = (kind + 1) % 3
                        break
                    }
                }
            }
            chosen?.let { entryOf(it) }?.let {
                it.queued = false
                it.nextAt = null
            }
            chosen
        }

    private fun dueKey(now: Long): JobKey? {
        var best: JobKey? = null
        var bestAt = Long.MAX_VALUE
        for ((key, entry) in genesis.other) {
            val at = entry.nextAt ?: continue
            if (at <= now && at < bestAt) {
                best = key
                bestAt = at
            }
        }
        for ((key, entry) in tips.other) {
            val at = entry.nextAt ?: continue
            if (at <= now && at < bestAt) {
                best = key
                bestAt = at
            }
        }
        return best
    }

    private fun entryOf(key: JobKey): Entry? =
        when (key) {
            is GenesisKey -> genesis[key]
            is TipKey -> tips[key]
        }

    private suspend fun process(key: JobKey) {
        if (synchronized(lock) { entryOf(key) } == null) return
        val timedOut = AtomicBoolean(false)
        val tokens = clients.map { it.beginJob() }
        val watchdog =
            scope.launch(Dispatchers.Default) {
                delay(limits.jobTimeoutMillis)
                timedOut.set(true)
                clients.forEachIndexed { i, client -> runCatching { client.cancelJob(tokens[i]) } }
            }
        val outcome =
            try {
                verify(key, timedOut)
            } catch (e: NotYet) {
                Outcome.Pending
            } catch (e: TxNotFoundException) {
                Outcome.Pending
            } catch (e: Invalid) {
                Outcome.Rejected
            } catch (e: ElectrumRpcException) {
                Outcome.Failed(e.javaClass.simpleName)
            } catch (e: RuntimeException) {
                Outcome.Failed(e.javaClass.simpleName)
            } catch (e: StackOverflowError) {
                Outcome.Failed(e.javaClass.simpleName)
            } finally {
                watchdog.cancel()
            }
        if (outcome is Outcome.Rejected || outcome is Outcome.Conflicting) {
            clients.forEach { runCatching { it.dropConnection() } }
        }
        synchronized(lock) { apply(key, outcome) }
    }

    private suspend fun <T> call(
        server: Int,
        timedOut: AtomicBoolean,
        block: (ElectrumRpc) -> T,
    ): T {
        while (true) {
            val wait = rateLimiters[server].tryTake()
            if (wait == 0L) break
            sleeper(wait)
        }
        if (timedOut.get() || closed) throw ElectrumRpcException("verification timed out")
        val result = block(clients[server])
        if (timedOut.get()) throw ElectrumRpcException("verification timed out")
        return result
    }

    /** Full check on one server, then the quorum on the others. */
    private suspend fun verify(
        key: JobKey,
        timedOut: AtomicBoolean,
    ): Outcome {
        val primary = Math.floorMod(synchronized(lock) { rotation++ }, serverCount)
        val proof =
            try {
                prove(primary, key, timedOut)
            } catch (e: Invalid) {
                // One server's "invalid" is not a verdict (a tip key covers every vote at that height): another
                // server has to find it invalid too, otherwise the primary lied or the servers disagree.
                return confirmInvalid(primary, key, timedOut)
            }
        var agreeing = 1
        for (other in clients.indices) {
            if (other == primary) continue
            val first =
                try {
                    headerHashAt(other, proof.height, timedOut)
                } catch (e: ElectrumRpcException) {
                    logger.debug { "a second server did not answer (${e.javaClass.simpleName})" }
                    continue
                }
            val last =
                try {
                    headerHashAt(other, proof.height + MIN_CONFIRMATIONS - 1, timedOut)
                } catch (e: ElectrumRpcException) {
                    logger.debug { "a second server did not answer (${e.javaClass.simpleName})" }
                    continue
                }
            if (first == null || last == null) continue
            if (!first.contentEquals(proof.blockHash) || !last.contentEquals(proof.endHash)) return Outcome.Conflicting
            agreeing++
        }
        return if (agreeing >= 2) {
            Outcome.Verified(proof.blockHash.hex(), proof.blockTime)
        } else {
            Outcome.Failed("NoQuorum")
        }
    }

    private suspend fun prove(
        server: Int,
        key: JobKey,
        timedOut: AtomicBoolean,
    ): Proof =
        when (key) {
            is GenesisKey -> proveGenesis(server, key, timedOut)
            is TipKey -> proveTip(server, key, timedOut)
        }

    /**
     * The primary found [key] invalid: run the full check again with each other server as primary. Only when one of
     * them finds it invalid as well is that a verdict ([Invalid] is thrown); if none confirms it (they prove it, do
     * not answer, or lag behind) the outcome is [Outcome.Conflicting] and the connections are dropped.
     */
    private suspend fun confirmInvalid(
        primary: Int,
        key: JobKey,
        timedOut: AtomicBoolean,
    ): Outcome {
        for (other in clients.indices) {
            if (other == primary) continue
            try {
                prove(other, key, timedOut)
            } catch (e: Invalid) {
                throw e
            } catch (e: NotYet) {
                logger.debug { "a second server could not confirm the rejection (not yet)" }
            } catch (e: TxNotFoundException) {
                logger.debug { "a second server could not confirm the rejection (not found)" }
            } catch (e: ElectrumRpcException) {
                logger.debug { "a second server could not confirm the rejection (${e.javaClass.simpleName})" }
            }
        }
        return Outcome.Conflicting
    }

    /** The hash of the header at [height] as [server] sees it, `null` if it has none (it lags behind). */
    private suspend fun headerHashAt(
        server: Int,
        height: Int,
        timedOut: AtomicBoolean,
    ): ByteArray? {
        val raw = call(server, timedOut) { it.blockHeaders(height, 1) }
        if (raw.isEmpty()) return null
        if (raw.size != 1 || raw[0].size != 80) throw ElectrumRpcException("malformed header answer")
        return BlockHeaders.hashInternal(BlockHeaders.parse(raw[0]))
    }

    /** `[height - 11, height + 5]` as far as the chain goes, linked and checked; the index of [height] in it. */
    private suspend fun fetchWindow(
        server: Int,
        height: Int,
        timedOut: AtomicBoolean,
        floor: BigInteger?,
    ): Pair<List<Header>, Int> {
        val start = maxOf(0, height - MTP_WINDOW)
        val index = height - start
        val wanted = index + MIN_CONFIRMATIONS
        val raw = call(server, timedOut) { it.blockHeaders(start, wanted) }
        if (raw.size > wanted || raw.any { it.size != 80 }) throw Invalid()
        // the server says the block exists (it just proved the transaction in it): no header is a lie
        if (raw.size <= index) throw if (floor == null) Invalid() else NotYet()
        val headers = raw.map { BlockHeaders.parse(it) }
        if (HeaderChainChecks.verifyLinkedWindow(headers, start, floor) != HeaderWindowResult.Ok) throw Invalid()
        val header = headers[index]
        if (header.time < BITCOIN_GENESIS_TIME) throw Invalid()
        if (!HeaderChainChecks.timeAboveMtp(header, headers.subList(0, index))) throw Invalid()
        return headers to index
    }

    private fun proofOf(
        headers: List<Header>,
        index: Int,
        height: Int,
    ): Proof {
        if (headers.size < index + MIN_CONFIRMATIONS) throw NotYet()
        return Proof(
            height,
            BlockHeaders.hashInternal(headers[index]),
            headers[index].time,
            BlockHeaders.hashInternal(headers[index + MIN_CONFIRMATIONS - 1]),
        )
    }

    private suspend fun proveTip(
        server: Int,
        key: TipKey,
        timedOut: AtomicBoolean,
    ): Proof {
        if (key.height < minTipHeight) throw Invalid()
        val (headers, index) = fetchWindow(server, key.height, timedOut, floorTarget)
        if (!tipPlausible(key.height, headers[index].time)) throw Invalid()
        return proofOf(headers, index, key.height)
    }

    private suspend fun proveGenesis(
        server: Int,
        key: GenesisKey,
        timedOut: AtomicBoolean,
    ): Proof {
        val txid = key.txidHex.unhex()
        val raw = call(server, timedOut) { it.rawTransaction(txid) }
        val tx = parseAuthenticated(raw, txid)
        val stripped = tx.copy(txIn = tx.txIn.map { it.copy(witness = ScriptWitness.empty) })
        if (Transaction.write(stripped).size == AMBIGUOUS_TX_SIZE) throw Invalid()
        val voterBytes = key.voter.bytes
        // a native P2WPKH spend: empty scriptSig, witness [signature, pubkey] (anything else, such as a P2WSH script
        // that merely ends in the pubkey, is not a proof that this key signed)
        val input =
            tx.txIn.firstOrNull {
                it.signatureScript.size() == 0 &&
                    it.witness.stack.size == 2 &&
                    it.witness.stack[1]
                        .toByteArray()
                        .contentEquals(voterBytes)
            } ?: throw Invalid()
        val prevTxid =
            input.outPoint.hash.value
                .toByteArray()
        val prevRaw = call(server, timedOut) { it.rawTransaction(prevTxid) }
        val prev = parseAuthenticated(prevRaw, prevTxid)
        val prevOutput = prev.txOut.getOrNull(input.outPoint.index.toInt()) ?: throw Invalid()
        if (!prevOutput.publicKeyScript
                .toByteArray()
                .contentEquals(BitcoinAddressDerivation.p2wpkhScriptPubKey(key.voter))
        ) {
            throw Invalid()
        }
        val merkle = call(server, timedOut) { it.transactionMerkle(txid, key.height) }
        if (merkle.blockHeight != key.height) throw Invalid()
        val (headers, index) = fetchWindow(server, key.height, timedOut, null)
        val root =
            try {
                MerkleVerifier.rootFor(txid, merkle.pos, merkle.branchInternal)
            } catch (e: IllegalArgumentException) {
                throw Invalid()
            }
        if (!root.contentEquals(headers[index].merkleRootInternal)) throw Invalid()
        // The branch must be exactly as deep as the block's real merkle tree, otherwise a 64-byte transaction could
        // present an inner node as a leaf (CVE-2017-12842). The coinbase sits at position 0, so its branch length
        // is the tree depth; it has to lead to the same root.
        val coinbase = call(server, timedOut) { it.coinbaseProof(key.height) }
        val coinbaseRoot =
            try {
                MerkleVerifier.rootFor(coinbase.txidInternal, 0, coinbase.branchInternal)
            } catch (e: IllegalArgumentException) {
                throw Invalid()
            }
        if (!coinbaseRoot.contentEquals(headers[index].merkleRootInternal)) throw Invalid()
        if (coinbase.branchInternal.size != merkle.branchInternal.size) throw Invalid()
        return proofOf(headers, index, key.height)
    }

    /** The transaction in [raw], which must hash to [txid]; anything else is the server's lie. */
    private fun parseAuthenticated(
        raw: ByteArray,
        txid: ByteArray,
    ): Transaction {
        val tx =
            try {
                Transaction.read(raw)
            } catch (e: RuntimeException) {
                throw Invalid()
            }
        if (!MessageDigest.isEqual(tx.hash.value.toByteArray(), txid)) throw Invalid()
        return tx
    }

    // ------------------------------------------------------------------------------------------ results

    /** Under [lock]. */
    private fun apply(
        key: JobKey,
        outcome: Outcome,
    ) {
        val entry = entryOf(key) ?: return
        val now = clockMillis()
        when (outcome) {
            is Outcome.Verified -> {
                entry.kind = Kind.VERIFIED
                entry.blockHashHex = outcome.blockHashHex
                entry.blockTime = outcome.blockTime
                entry.nextAt = null
                entry.failures = 0
                uncount(entry)
                store?.put(StoredAnchor(key.line(), outcome.blockHashHex, outcome.blockTime))
            }
            Outcome.Pending -> {
                entry.kind = Kind.PENDING
                entry.nextAt =
                    now + jitter(doubled(limits.pendingRetrySeconds, entry.failures++, limits.pendingMaxSeconds))
            }
            Outcome.Conflicting -> {
                entry.kind = Kind.CONFLICTING
                entry.nextAt = now + jitter(limits.conflictRetrySeconds)
                lastErrorClass = "Conflicting"
            }
            Outcome.Rejected -> {
                entry.kind = Kind.REJECTED
                entry.nextAt = now + limits.rejectedBlockSeconds * 1000
                uncount(entry)
            }
            is Outcome.Failed -> {
                entry.kind = Kind.LOOKUP_FAILED
                lastErrorClass = outcome.errorClass
                entry.nextAt =
                    now + jitter(doubled(limits.failureBaseSeconds, entry.failures++, limits.failureMaxSeconds))
            }
        }
        // verified results sit in the verified half, everything else in the other half
        when (key) {
            is GenesisKey -> genesis.set(key, entry)
            is TipKey -> tips.set(key, entry)
        }
        if (outcome is Outcome.Rejected) logger.debug { "Karma anchor rejected: ${key.logPreview()}" }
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
         * The production verifier. Servers are told apart by `host:port` (equal ones are dropped before anything is
         * built). In anonymity mode without a SOCKS proxy or [allowClearnetInAnonymity], or without servers, no
         * client is built and nothing ever connects. [stateFile] keeps verified results across restarts.
         */
        fun create(
            servers: List<ElectrumServerConfig>,
            socks: SocksProxyConfig?,
            anonymityActive: Boolean,
            allowClearnetInAnonymity: Boolean,
            stateFile: Path?,
        ): KarmaAnchorVerifier {
            val distinct = servers.distinctBy { it.host.lowercase() to it.port }
            val mode = ElectrumTransportPolicy.resolveMode(distinct, socks, anonymityActive, allowClearnetInAnonymity)
            val usable = mode == ElectrumMode.CLEARNET || mode == ElectrumMode.SOCKS
            val clients: List<ElectrumRpc> =
                if (usable) {
                    // one client per server: a list given to one client is failover, not a quorum
                    distinct.map { BoundedElectrumClient(listOf(it), socks, limits = ElectrumLimits(maxHeaders = 17)) }
                } else {
                    emptyList()
                }
            return KarmaAnchorVerifier(
                clients = clients,
                mode = mode,
                clockMillis = System::currentTimeMillis,
                dispatcher = Dispatchers.IO.limitedParallelism(1),
                limits = AnchorVerifierLimits(),
                rateLimiters = clients.map { TokenBucket() },
                floorTarget = DIFFICULTY_FLOOR_TARGET,
                minTipHeight = CHECKPOINT_HEIGHT,
                checkpointTime = CHECKPOINT_TIME,
                store = stateFile?.let { KarmaAnchorStore(it) },
            )
        }
    }
}

private fun JobKey.logPreview(): String =
    when (this) {
        is GenesisKey -> "genesis height $height txid ${txidHex.take(16)}"
        is TipKey -> "tip height $height"
    }

private fun ByteArray.hex(): String = joinToString("") { "%02x".format(it) }

private fun String.unhex(): ByteArray = ByteArray(length / 2) { i -> substring(2 * i, 2 * i + 2).toInt(16).toByte() }
