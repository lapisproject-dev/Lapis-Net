package net.lapisphilosophorum.lapisnet.virtus

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.libp2p.core.PeerId
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
import kotlin.time.Duration.Companion.seconds

/**
 * The reserved share of the on-chain intake under a flood, on the simulated clock of [FloodSim]: attackers use a fresh
 * publisher key and a fresh payer identity for every arrival (the cheapest possible attack), a real record of a payer
 * in good standing arrives at the worst moment, right behind the attack.
 *
 * Companion of [OnChainSpamFloodTest], which keeps covering the open share (nobody has standing there).
 */
class OnChainReservedIntakeFloodTest :
    FunSpec({
        val unprovenPlaces = 1_000
        val limits = VerifierLimits(maxQueuedOutpoints = 256)
        val sweepShare = limits.maxQueuedOutpoints - limits.maxQueuedOutpoints / 2
        val maxWaitMillis =
            (unprovenPlaces + sweepShare) * 3 * CALLS_PER_REAL_JOB * CALL_MILLIS + limits.sweepIntervalMillis
        val seed = 7L

        val real = Payment(nonce = ByteArray(8) { 99 }, height = 900_000)
        val good = (1..3).map { Payment(nonce = ByteArray(8) { _ -> it.toByte() }, height = 900_000 + it) }
        val elsewhere = OnChainCommitment.paymentScriptPubKey(Secp256k1KeyPair.generate().publicKey)

        fun badPool() =
            (1..80)
                .map {
                    Payment(
                        recipientScript = elsewhere,
                        nonce = ByteArray(8) { _ -> it.toByte() },
                        height = 900_100 + it,
                    )
                }.toMutableList()

        fun newSim() = FloodSim(seed, unprovenPlaces, limits, real, good, badPool())

        val honestPublisher = PeerId.random()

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
            (lightning + proven).forEach { arrive(it, honestPublisher) }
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

        /** A fresh unproven record signed by [keys], from a fresh publisher key. */
        fun FloodSim.arriveFrom(
            keys: Secp256k1KeyPair,
            viewId: Secp256k1KeyPair = Secp256k1KeyPair.generate(),
        ): IntakeDecision {
            val record =
                LtrRecord.create(
                    keys,
                    chainCid(),
                    viewId.publicKey,
                    1_000,
                    OnChainProof(ByteArray(32).also(java.security.SecureRandom()::nextBytes), 0),
                )
            return arrive(record, PeerId.random())
        }

        for (attackers in listOf(3, 10)) {
            fun FloodSim.attack() {
                // far more than the budget, each arrival with a fresh publisher key and a fresh payer identity
                repeat(attackers * 10) { arrive(spam(), PeerId.random()) }
            }

            test(
                "$attackers attackers with fresh keys: the record of a payer in good standing still gets in and is verified",
            ).config(timeout = 120.seconds) {
                val sim = newSim()
                sim.standingOf = { it == real.payer.publicKey }
                val protectedRecords = sim.addProtected()
                val realRecord = real.record()
                repeat(30) { sim.round { sim.attack() } }
                // the attack never touched the reserved share
                sim.intake.refusals().reserved shouldBe 0L
                (sim.intake.refusals().open > 0) shouldBe true

                var decision: IntakeDecision? = null
                sim.round {
                    sim.attack()
                    decision = sim.arrive(realRecord, honestPublisher)
                }
                decision shouldBe IntakeDecision.ADMITTED_RESERVED
                val arrived = sim.now
                while (!sim.isVerified(realRecord)) {
                    (sim.now - arrived <= maxWaitMillis) shouldBe true
                    sim.index.isTrackedByContentId(realRecord) shouldBe true
                    sim.round { sim.attack() }
                }
                println(
                    "reserved flood attackers=$attackers: verified ${(sim.now - arrived) / 1000} s after arrival " +
                        "(bound ${maxWaitMillis / 1000} s), refusals=${sim.intake.refusals()}",
                )
                (sim.now - arrived <= maxWaitMillis) shouldBe true
                sim.intake.refusals().reserved shouldBe 0L
                sim.checkProtected(protectedRecords)
                sim.refused.none { sim.index.isTrackedByContentId(it) } shouldBe true
                (sim.unprovenInIndex() <= unprovenPlaces) shouldBe true
                sim.verifier.close()
            }

            test(
                "$attackers attackers with fresh keys: the same moment with a payer without standing is ignored, the stated limit",
            ).config(timeout = 120.seconds) {
                val sim = newSim()
                // nobody has standing
                val protectedRecords = sim.addProtected()
                val realRecord = real.record()
                repeat(30) { sim.round { sim.attack() } }
                var decision: IntakeDecision? = null
                sim.round {
                    sim.attack()
                    decision = sim.arrive(realRecord, honestPublisher)
                }
                decision shouldBe IntakeDecision.OVER_BUDGET
                sim.index.isTrackedByContentId(realRecord) shouldBe false
                sim.checkProtected(protectedRecords)
                sim.refused.none { sim.index.isTrackedByContentId(it) } shouldBe true
                sim.verifier.close()
            }

            test(
                "$attackers attackers, one of them holds a good identity: its burst is bounded and a second good payer gets in",
            ).config(timeout = 120.seconds) {
                val sim = newSim()
                val attackerKeys = Secp256k1KeyPair.generate()
                sim.standingOf = { it == attackerKeys.publicKey || it == real.payer.publicKey }
                val protectedRecords = sim.addProtected()
                val realRecord = real.record()
                var reserveDraws = 0
                val rounds = 30
                repeat(rounds) {
                    sim.round {
                        sim.attack()
                        // the good identity tries many times a minute, each time under a fresh publisher key
                        repeat(10) {
                            if (sim.arriveFrom(attackerKeys) ==
                                IntakeDecision.ADMITTED_RESERVED
                            ) {
                                reserveDraws++
                            }
                        }
                    }
                }
                // per-payer burst (4) plus a quarter of one per minute over the rounds
                (reserveDraws <= OnChainIntakeLimiter.DEFAULT_PER_STANDING_BURST + rounds / 4 + 1) shouldBe true
                (reserveDraws >= 1) shouldBe true
                var decision: IntakeDecision? = null
                sim.round {
                    sim.attack()
                    repeat(10) { sim.arriveFrom(attackerKeys) }
                    decision = sim.arrive(realRecord, honestPublisher)
                }
                // the reserve (burst 6) was not drained by the one identity: it only takes a quarter of the refills
                decision shouldBe IntakeDecision.ADMITTED_RESERVED
                sim.checkProtected(protectedRecords)
                sim.refused.none { sim.index.isTrackedByContentId(it) } shouldBe true
                sim.verifier.close()
            }

            test(
                "$attackers attackers, one with a good identity over many rounds: second good payers still get in",
            ).config(timeout = 300.seconds) {
                val sim = newSim()
                val attackerKeys = Secp256k1KeyPair.generate()
                val honest = mutableSetOf(real.payer.publicKey)
                sim.standingOf = { it == attackerKeys.publicKey || it in honest }
                val protectedRecords = sim.addProtected()
                // steady state: the attacker retries ten times a minute for a long time, drawing whenever it may
                repeat(40) {
                    sim.round {
                        sim.attack()
                        repeat(10) { sim.arriveFrom(attackerKeys) }
                    }
                }
                // after its burst the attacker takes at most a quarter of the refills; a different honest payer
                // arrives in each of the following rounds, right behind the attacker
                var served = 0
                val checks = 12
                repeat(checks) {
                    var decision: IntakeDecision? = null
                    sim.round {
                        sim.attack()
                        repeat(10) { sim.arriveFrom(attackerKeys) }
                        val payer = Secp256k1KeyPair.generate()
                        honest += payer.publicKey
                        decision = sim.arriveFrom(payer)
                    }
                    if (decision == IntakeDecision.ADMITTED_RESERVED) served++
                }
                // the reserve refills 1 per minute and the attacker takes at most 0.25: others get the rest
                (served >= checks * 3 / 4 - 1) shouldBe true
                sim.checkProtected(protectedRecords)
                sim.refused.none { sim.index.isTrackedByContentId(it) } shouldBe true
                sim.verifier.close()
            }

            test("$attackers attackers: standing that is lost in the middle of the attack ends the reserve use")
                .config(timeout = 120.seconds) {
                    val sim = newSim()
                    val attackerKeys = Secp256k1KeyPair.generate()
                    var standing = true
                    sim.standingOf = { standing && (it == attackerKeys.publicKey || it == real.payer.publicKey) }
                    val protectedRecords = sim.addProtected()
                    val realRecord = real.record()
                    repeat(10) {
                        sim.round {
                            sim.attack()
                            repeat(10) { sim.arriveFrom(attackerKeys) }
                        }
                    }
                    standing = false
                    var reserveDraws = 0
                    repeat(10) {
                        sim.round {
                            sim.attack()
                            repeat(10) {
                                if (sim.arriveFrom(attackerKeys) ==
                                    IntakeDecision.ADMITTED_RESERVED
                                ) {
                                    reserveDraws++
                                }
                            }
                        }
                    }
                    reserveDraws shouldBe 0
                    var decision: IntakeDecision? = null
                    sim.round {
                        sim.attack()
                        decision = sim.arrive(realRecord, honestPublisher)
                    }
                    decision shouldBe IntakeDecision.OVER_BUDGET
                    sim.index.isTrackedByContentId(realRecord) shouldBe false
                    sim.checkProtected(protectedRecords)
                    sim.refused.none { sim.index.isTrackedByContentId(it) } shouldBe true
                    sim.verifier.close()
                }
        }
    })
