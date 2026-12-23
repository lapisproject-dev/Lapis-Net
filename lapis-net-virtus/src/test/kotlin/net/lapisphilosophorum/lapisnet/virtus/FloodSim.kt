package net.lapisphilosophorum.lapisnet.virtus

import io.libp2p.core.PeerId
import kotlinx.coroutines.Dispatchers
import net.lapisphilosophorum.lapisnet.chain.ElectrumMode
import net.lapisphilosophorum.lapisnet.chain.TokenBucket
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
import java.util.Random

internal const val ROUND_MILLIS = 60_000L

/** One Electrum call costs one second at the production rate limit; a real record needs at most five. */
internal const val CALL_MILLIS = 1_000L
internal const val CALLS_PER_REAL_JOB = 5L

/**
 * A deterministic model of a node under an unproven on-chain record flood, on a simulated clock: the real
 * [OnChainIntakeLimiter] (production values), the real [LtrRecordIndex] quota and the real [OnChainProofVerifier]
 * (production values except the size, see [OnChainSpamFloodTest]), wired the way [LtrGossip] wires them, over a fake
 * Electrum server that answers one call per simulated second.
 */
internal class FloodSim(
    seed: Long,
    unprovenPlaces: Int,
    limits: VerifierLimits,
    private val real: Payment,
    private val good: List<Payment>,
    private val bad: MutableList<Payment>,
) {
    var now = BLOCK_TIME * 1000
    private val rng = Random(seed)
    private val rpc = FakeElectrumRpc(real, *good.toTypedArray(), *bad.toTypedArray())
    private val random =
        object : Random(seed) {
            override fun nextDouble(): Double = 0.5
        }
    val verifier =
        OnChainProofVerifier(
            rpcFactory = { rpc },
            mode = ElectrumMode.CLEARNET,
            serverCount = 1,
            store = null,
            clockMillis = { now },
            dispatcher = Dispatchers.Default.limitedParallelism(1),
            limits = limits,
            rateLimiter = TokenBucket(10, 1.0) { now },
            floorTarget = EASY_FLOOR,
            sleeper = { now += it },
            random = random,
            gossipBudget = TokenBucket(256, 5.0) { now },
        )
    val intake = OnChainIntakeLimiter(clockMillis = { now })

    /** Which payers this simulated node holds in good standing; nobody by default, as before the reserved share. */
    var standingOf: (Secp256k1PublicKey) -> Boolean = { false }
    val index = LtrRecordIndex(maxUnverifiedOnChain = unprovenPlaces)
    val refused = mutableListOf<LtrRecord>()
    private val viewId = Secp256k1KeyPair.generate().publicKey
    private var badUsed = 0

    init {
        intake.standing = OnChainIntakeStanding { standingOf(it) }
        index.isVerified = { verifier.statusOf(it).check == ProofCheck.VERIFIED }
        index.onAdded = { verifier.enqueue(it) }
    }

    /** What [LtrGossip.onGossipMessage] does with a decoded record, minus the storage. */
    fun arrive(
        record: LtrRecord,
        from: PeerId,
    ): IntakeDecision {
        val decision = LtrGossip.intakeDecision(record, from, intake, verifier)
        when (decision) {
            IntakeDecision.KNOWN_FINAL -> Unit
            IntakeDecision.OVER_BUDGET -> refused += record
            else -> index.add(record)
        }
        return decision
    }

    /** One free record: mostly a transaction nobody knows (one call), sometimes a real one paying someone else. */
    fun spam(): LtrRecord {
        val proof =
            if (rng.nextInt(5) == 0 && badUsed < bad.size) {
                return bad[badUsed++].record()
            } else {
                OnChainProof(ByteArray(32).also(rng::nextBytes), 0)
            }
        return LtrRecord.create(Secp256k1KeyPair.generate(), chainCid(), viewId, 1_000, proof)
    }

    suspend fun drain() {
        var steps = 0
        while (verifier.runDueJob()) check(++steps < 100_000)
    }

    /** One minute: the arrivals of [attack], the sweep of the index, then the worker for the rest of the minute. */
    suspend fun round(attack: () -> Unit = {}) {
        val start = now
        attack()
        verifier.sweepOnce(index.onChainRecordsInOrder())
        while (now < start + ROUND_MILLIS) {
            if (!verifier.runDueJob()) now = start + ROUND_MILLIS
        }
    }

    fun isVerified(record: LtrRecord): Boolean = verifier.statusOf(record).check == ProofCheck.VERIFIED

    fun unprovenInIndex(): Int = index.onChainRecordsInOrder().count { !isVerified(it) }
}
