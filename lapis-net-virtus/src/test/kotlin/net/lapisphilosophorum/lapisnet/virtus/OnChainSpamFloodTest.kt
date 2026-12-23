package net.lapisphilosophorum.lapisnet.virtus

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
import net.lapisphilosophorum.lapisnet.networking.deriveLibp2pPeerId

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
                (unprovenPlaces - OnChainIntakeLimiter.TOTAL_BURST) /
                    (OnChainIntakeLimiter.TOTAL_PER_MINUTE / 60.0) * 1000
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
            val rate = OnChainIntakeLimiter.TOTAL_PER_MINUTE / 60.0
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
