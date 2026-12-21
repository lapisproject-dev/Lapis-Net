package net.lapisphilosophorum.lapisnet.virtus

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.libp2p.core.PeerId
import kotlinx.coroutines.Dispatchers
import net.lapisphilosophorum.lapisnet.chain.ElectrumMode
import net.lapisphilosophorum.lapisnet.chain.TokenBucket
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
import net.lapisphilosophorum.lapisnet.networking.deriveLibp2pPeerId
import java.util.Random

private const val ROUND_MILLIS = 60_000L

/** One Electrum call costs one second at the production rate limit; a real record needs at most five. */
private const val CALL_MILLIS = 1_000L
private const val CALLS_PER_REAL_JOB = 5L

/**
 * A deterministic model of a node under an unproven on-chain record flood, on a simulated clock: the real
 * [OnChainIntakeLimiter] (production values), the real [LtrRecordIndex] quota and the real [OnChainProofVerifier]
 * (production values except the size, see [OnChainSpamFloodTest]), wired the way [LtrGossip] wires them, over a fake
 * Electrum server that answers one call per simulated second.
 */
private class FloodSim(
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
    val index = LtrRecordIndex(maxUnverifiedOnChain = unprovenPlaces)
    val refused = mutableListOf<LtrRecord>()
    private val viewId = Secp256k1KeyPair.generate().publicKey
    private var badUsed = 0

    init {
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

class OnChainSpamFloodTest :
    FunSpec({
        // production values, scaled down together so that the ratio (sweep share) / (unproven places) stays that of
        // production (1 024 / 8 000, about 0.13): the bound below only holds for that ratio
        val unprovenPlaces = 1_000
        val limits = VerifierLimits(maxQueuedOutpoints = 256)
        val sweepShare = limits.maxQueuedOutpoints - limits.maxQueuedOutpoints / 2

        // W <= (U + S) * 3c + sweep interval, c = five calls
        val maxWaitMillis =
            (unprovenPlaces + sweepShare) * 3 * CALLS_PER_REAL_JOB * CALL_MILLIS + limits.sweepIntervalMillis
        // an unproven record lives at least (U - burst) / intake rate, which must exceed the bound
        val lifetimeMillis =
            (
                (unprovenPlaces - OnChainIntakeLimiter.DEFAULT_GLOBAL_BURST) /
                    (OnChainIntakeLimiter.DEFAULT_GLOBAL_PER_MINUTE / 60.0) * 1000
            ).toLong()

        val real = Payment(nonce = ByteArray(8) { 99 }, height = 900_000)
        val good = (1..3).map { Payment(nonce = ByteArray(8) { _ -> it.toByte() }, height = 900_000 + it) }
        val elsewhere = OnChainCommitment.paymentScriptPubKey(Secp256k1KeyPair.generate().publicKey)

        fun badPool() =
            (1..80)
                .map {
                    Payment(
                        recipientScript = elsewhere,
                        nonce = ByteArray(8) { _ -> it.toByte() },
                        height =
                            900_100 + it,
                    )
                }.toMutableList()

        fun newPeer() = DualKeyIdentity.generate().deriveLibp2pPeerId()

        val honest = newPeer()

        /** Lightning records and already proven on-chain records: nothing may push them out. */
        suspend fun FloodSim.addProtected(): List<LtrRecord> {
            val lightning =
                (1..5).map {
                    LtrRecord.create(
                        Secp256k1KeyPair.generate(),
                        chainCid((10 + it).toByte()),
                        Secp256k1KeyPair.generate().publicKey,
                        1_000,
                        LightningProof(ByteArray(32) { 1 }, ByteArray(32) { _ -> it.toByte() }, "lnbc1example"),
                    )
                }
            val proven = good.map { it.record() }
            (lightning + proven).forEach { arrive(it, honest) }
            drain()
            proven.forEach { isVerified(it) shouldBe true }
            return lightning + proven
        }

        fun FloodSim.checkProtected(protectedRecords: List<LtrRecord>) {
            protectedRecords.forEach {
                index.isTrackedByContentId(it) shouldBe true
                isVerified(it) shouldBe true
            }
        }

        test("the bound is consistent: an unproven record outlives the longest wait") {
            (lifetimeMillis > maxWaitMillis) shouldBe true
            // R_in * 3c * (1 + S/U) < 1
            val rate = OnChainIntakeLimiter.DEFAULT_GLOBAL_PER_MINUTE / 60.0
            (rate * 3 * CALLS_PER_REAL_JOB * (1.0 + sweepShare.toDouble() / unprovenPlaces) < 1.0) shouldBe true
        }

        for (seed in 1L..3L) {
            test(
                "seed $seed: a real record before a one-peer flood, and one arriving into the saturated index, by gossip or sweep",
            ) {
                for ((arrivesLate, viaRestore) in listOf(false to false, true to false, false to true, true to true)) {
                    val sim = FloodSim(seed, unprovenPlaces, limits, real, good, badPool())
                    val protectedRecords = sim.addProtected()
                    val attacker = newPeer()
                    val realRecord = real.record()
                    var admitted = 0

                    fun attack() {
                        // far above the budget: the attacker's own limit is one a minute
                        repeat(5) { if (sim.arrive(sim.spam(), attacker) == IntakeDecision.ADMITTED) admitted++ }
                    }
                    if (arrivesLate) {
                        // long enough for the unproven places to fill up and the oldest to be replaced
                        while (sim.unprovenInIndex() < unprovenPlaces) sim.round(::attack)
                        repeat(20) { sim.round(::attack) }
                        sim.unprovenInIndex() shouldBe unprovenPlaces
                    }
                    val arrived = sim.now
                    if (viaRestore) {
                        // a record that is only found by the sweep: restored from disk or refused by the gossip budget
                        sim.index.onAdded = null
                        sim.index.add(realRecord) shouldBe true
                        sim.index.onAdded = { sim.verifier.enqueue(it) }
                    } else {
                        sim.arrive(realRecord, honest) shouldBe IntakeDecision.ADMITTED
                    }
                    while (!sim.isVerified(realRecord)) {
                        (sim.now - arrived <= maxWaitMillis) shouldBe true
                        sim.index.isTrackedByContentId(realRecord) shouldBe true
                        sim.round(::attack)
                    }
                    println(
                        "flood seed=$seed late=$arrivesLate restore=$viaRestore: " +
                            "verified after ${(sim.now - arrived) / 1000} s (bound ${maxWaitMillis / 1000} s), admitted=$admitted refused=${sim.intake.refusedCount()}",
                    )
                    (sim.now - arrived <= maxWaitMillis) shouldBe true
                    sim.checkProtected(protectedRecords)
                    (sim.intake.refusedCount() > 0) shouldBe true
                    sim.refused.none { sim.index.isTrackedByContentId(it) } shouldBe true
                    (sim.unprovenInIndex() <= unprovenPlaces) shouldBe true
                    sim.verifier.close()
                }
            }

            test("seed $seed: ten attacking peers use up the global budget, the real record arrives at a bad moment") {
                val sim = FloodSim(seed, unprovenPlaces, limits, real, good, badPool())
                val protectedRecords = sim.addProtected()
                val attackers = List(10) { newPeer() }
                val realRecord = real.record()

                fun attack() {
                    // two attempts per peer and minute against three global tokens a minute
                    attackers.forEach { peer -> repeat(2) { sim.arrive(sim.spam(), peer) } }
                }
                repeat(30) { sim.round(::attack) }

                // the honest relay arrives right behind the attackers, the global bucket is empty: today's behaviour
                // is that the record is ignored at this node, neither stored nor forwarded
                var decision = IntakeDecision.ADMITTED
                sim.round {
                    attack()
                    decision = sim.arrive(realRecord, honest)
                }
                decision shouldBe IntakeDecision.OVER_BUDGET
                sim.index.isTrackedByContentId(realRecord) shouldBe false

                // as soon as a token is free again (the attack paused for a minute) a resend gets in
                sim.round()
                val arrived = sim.now
                sim.arrive(realRecord, honest) shouldBe IntakeDecision.ADMITTED
                while (!sim.isVerified(realRecord)) {
                    (sim.now - arrived <= maxWaitMillis) shouldBe true
                    sim.round(::attack)
                }
                println("flood seed=$seed ten peers: verified ${(sim.now - arrived) / 1000} s after the resend")
                sim.checkProtected(protectedRecords)
                (sim.intake.refusedCount() > 0) shouldBe true
                sim.refused.none { sim.index.isTrackedByContentId(it) && it != realRecord } shouldBe true
                sim.verifier.close()
            }
        }
    })
