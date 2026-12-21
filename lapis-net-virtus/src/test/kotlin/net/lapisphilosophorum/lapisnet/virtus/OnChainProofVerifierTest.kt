package net.lapisphilosophorum.lapisnet.virtus

import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.doubles.shouldBeGreaterThan
import io.kotest.matchers.ints.shouldBeLessThan
import io.kotest.matchers.shouldBe
import kotlinx.coroutines.Dispatchers
import net.lapisphilosophorum.lapisnet.chain.ElectrumMode
import net.lapisphilosophorum.lapisnet.chain.ElectrumRpc
import net.lapisphilosophorum.lapisnet.chain.TokenBucket
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
import java.nio.file.Files
import java.nio.file.Path
import java.util.Random

private const val HOUR = 3_600_000L
private const val DAY = 24 * HOUR

private class Harness(
    val rpc: FakeElectrumRpc,
    mode: ElectrumMode = ElectrumMode.CLEARNET,
    stateFile: Path? = null,
    limits: VerifierLimits = VerifierLimits(),
    burst: Int = 1_000,
    gossipBudget: TokenBucket = TokenBucket(1_000_000, 1_000.0),
    seed: Long = 1L,
    client: ElectrumRpc = rpc,
    serverCount: Int = 1,
) {
    var now = BLOCK_TIME * 1000
    var slept = 0L
    var clientsCreated = 0
    val verifier =
        OnChainProofVerifier(
            rpcFactory = {
                clientsCreated++
                client
            },
            mode = mode,
            serverCount = serverCount,
            store = stateFile?.let { ChainVerificationStore(it) },
            clockMillis = { now },
            dispatcher = Dispatchers.Default.limitedParallelism(1),
            limits = limits,
            rateLimiter = TokenBucket(burst, 1.0) { now },
            floorTarget = EASY_FLOOR,
            sleeper = {
                slept += it
                now += it
            },
            random =
                object : Random(seed) {
                    override fun nextDouble(): Double = 0.5
                },
            gossipBudget = gossipBudget,
        )

    suspend fun drain() {
        var steps = 0
        while (verifier.runDueJob()) check(++steps < 10_000)
    }

    suspend fun check(vararg records: LtrRecord): ProofStatus {
        records.forEach { verifier.enqueue(it) }
        drain()
        return verifier.statusOf(records.first())
    }

    fun reason(record: LtrRecord): ProofCheckReason = verifier.statusOf(record).reason
}

class OnChainProofVerifierTest :
    FunSpec({
        suspend fun reasonFor(
            payment: Payment,
            record: LtrRecord = payment.record(),
            rpc: FakeElectrumRpc = FakeElectrumRpc(payment),
        ): ProofCheckReason {
            val harness = Harness(rpc)
            return harness.check(record).reason.also { harness.verifier.close() }
        }

        test("a paid, bound and six times confirmed boost is verified and carries weight") {
            val payment = Payment()
            val harness = Harness(FakeElectrumRpc(payment))
            val record = payment.record()

            harness.reason(record) shouldBe ProofCheckReason.PENDING
            val status = harness.check(record)

            status shouldBe ProofStatus(ProofCheckReason.VERIFIED_ONCHAIN, 6)
            LtrWeightCalculator.accumulatedWeightMsat(listOf(record), harness.verifier, BLOCK_TIME) shouldBeGreaterThan
                0.0
            harness.rpc.calls shouldBe 5
            harness.verifier.close()
        }

        test("a record claiming more than was paid is rejected, not capped") {
            val payment = Payment(amountSat = 1_000)
            val record = payment.record(value = 1_000_001)
            val harness = Harness(FakeElectrumRpc(payment))

            harness.check(record).reason shouldBe ProofCheckReason.AMOUNT_EXCEEDS_PAYMENT
            LtrWeightCalculator.accumulatedWeightMsat(listOf(record), harness.verifier, BLOCK_TIME) shouldBe 0.0
        }

        test("wrong recipient, commitment, payer, binding count and output index are rejected") {
            val elsewhere =
                Payment(recipientScript = OnChainCommitment.paymentScriptPubKey(Secp256k1KeyPair.generate().publicKey))
            reasonFor(elsewhere) shouldBe ProofCheckReason.WRONG_RECIPIENT

            val payment = Payment()
            reasonFor(payment, payment.record(recordNonce = ByteArray(8))) shouldBe ProofCheckReason.BINDING_MISMATCH
            // somebody else copies txid and vout of a public payment
            reasonFor(payment, payment.record(recordPayer = Secp256k1KeyPair.generate())) shouldBe
                ProofCheckReason.BINDING_MISMATCH

            reasonFor(Payment(bindings = emptyList())) shouldBe ProofCheckReason.MISSING_BINDING
            val binding = OnChainCommitment.opReturnScript("LNV1".toByteArray() + ByteArray(32))
            reasonFor(Payment(bindings = listOf(binding, binding))) shouldBe ProofCheckReason.MISSING_BINDING

            reasonFor(payment, payment.record(outputIndex = 7)) shouldBe ProofCheckReason.BAD_OUTPUT_INDEX
        }

        test("mempool and five confirmations stay unverified and expire after 72 hours") {
            val five = Payment(headerCount = 5)
            val harness = Harness(FakeElectrumRpc(five))
            val record = five.record()

            harness.check(record) shouldBe ProofStatus(ProofCheckReason.UNCONFIRMED, 5)
            harness.now += 72 * HOUR
            harness.drain()
            harness.reason(record) shouldBe ProofCheckReason.EXPIRED

            val mempool = Payment()
            val rpc = FakeElectrumRpc(mempool).apply { reportedHeight = 0 }
            Harness(rpc).check(mempool.record()) shouldBe ProofStatus(ProofCheckReason.UNCONFIRMED, 0)
        }

        test("an unknown transaction is retried with backoff and expires after seven days") {
            val payment = Payment()
            val rpc = FakeElectrumRpc(payment).apply { unknown = true }
            val harness = Harness(rpc)
            val record = payment.record()

            harness.check(record).reason shouldBe ProofCheckReason.TX_NOT_FOUND
            harness.now += 9 * 60_000
            harness.drain()
            rpc.calls shouldBe 1
            harness.now += 2 * 60_000
            harness.drain()
            rpc.calls shouldBe 2
            harness.now += 7 * DAY
            harness.drain()
            harness.reason(record) shouldBe ProofCheckReason.EXPIRED
        }

        test("one lying server cannot expire a genuine record: the next server is asked") {
            val payment = Payment()
            val liar = FakeElectrumRpc(payment).apply { reportedHeight = 0 }
            val honest = FakeElectrumRpc(payment)
            val harness = Harness(liar, client = SwitchingRpc(liar, honest), serverCount = 2)
            val record = payment.record()

            harness.check(record).reason shouldBe ProofCheckReason.UNCONFIRMED
            harness.now += 73 * HOUR
            harness.drain()
            harness.reason(record) shouldBe ProofCheckReason.VERIFIED_ONCHAIN
            harness.verifier.close()
        }

        test("a record expires once every configured server has said no in a row") {
            val payment = Payment()
            val a = FakeElectrumRpc(payment).apply { unknown = true }
            val b = FakeElectrumRpc(payment).apply { unknown = true }
            val harness = Harness(a, client = SwitchingRpc(a, b), serverCount = 2)
            val record = payment.record()

            harness.check(record).reason shouldBe ProofCheckReason.TX_NOT_FOUND
            harness.now += 8 * DAY
            harness.drain()
            harness.reason(record) shouldBe ProofCheckReason.EXPIRED
            harness.verifier.close()
        }

        test("a lying server that is asked twice in a row (honest one unreachable) cannot expire a genuine record") {
            val payment = Payment()
            val liar = FakeElectrumRpc(payment).apply { unknown = true }
            val honest = FakeElectrumRpc(payment)
            val router = FallbackRpc(liar, honest)
            val harness = Harness(liar, client = router, serverCount = 2)
            val record = payment.record()

            harness.check(record).reason shouldBe ProofCheckReason.TX_NOT_FOUND
            router.secondDown = true
            harness.now += 8 * DAY
            harness.drain()
            harness.reason(record) shouldBe ProofCheckReason.TX_NOT_FOUND
            router.secondDown = false
            repeat(6) {
                harness.now += 2 * DAY
                harness.drain()
            }
            harness.reason(record) shouldBe ProofCheckReason.VERIFIED_ONCHAIN
            harness.verifier.close()
        }

        test("a server that serves the transaction but leaves it out of the history is a liar, never final") {
            val payment = Payment()
            val rpc = FakeElectrumRpc(payment).apply { hideFromHistory = true }
            val harness = Harness(rpc)
            val record = payment.record()

            harness.check(record).reason shouldBe ProofCheckReason.SERVER_UNREACHABLE
            harness.now += 8 * DAY
            harness.drain()
            harness.reason(record) shouldBe ProofCheckReason.SERVER_UNREACHABLE
            harness.verifier.close()
        }

        test("one payment backs one record only, in either order and after a restart") {
            val payment = Payment()
            val first = payment.record(value = 500_000, timestamp = BLOCK_TIME - 900)
            val second = payment.record(value = 600_000, timestamp = BLOCK_TIME - 600)
            for (order in listOf(listOf(first, second), listOf(second, first))) {
                val harness = Harness(FakeElectrumRpc(payment))
                order.forEach { harness.check(it) }
                harness.reason(first) shouldBe ProofCheckReason.VERIFIED_ONCHAIN
                harness.reason(second) shouldBe ProofCheckReason.DUPLICATE_PAYMENT
            }

            val file = Files.createTempDirectory("chain-state").resolve(LTR_CHAIN_VERIFICATION_FILE)
            Harness(FakeElectrumRpc(payment), stateFile = file).also { it.check(first, second) }.verifier.close()
            val rpc = FakeElectrumRpc(payment)
            val restarted = Harness(rpc, stateFile = file)
            restarted.reason(first) shouldBe ProofCheckReason.VERIFIED_ONCHAIN
            restarted.reason(second) shouldBe ProofCheckReason.DUPLICATE_PAYMENT
            restarted.check(first)
            rpc.calls shouldBe 0

            // replayed later with a fresh timestamp, the record that held the payment being gone
            val replay = payment.record(timestamp = BLOCK_TIME + 30 * 24 * 3600)
            restarted.check(replay).reason shouldBe ProofCheckReason.TIMESTAMP_AFTER_CONFIRMATION
        }

        test("a lying server causes no verdict, and a later honest answer verifies") {
            val payment = Payment()
            val record = payment.record()
            val rpc = FakeElectrumRpc(payment).apply { lieAboutTransaction = true }
            val harness = Harness(rpc)

            harness.check(record).reason shouldBe ProofCheckReason.SERVER_UNREACHABLE
            rpc.lieAboutTransaction = false
            rpc.lieAboutMerkle = true
            harness.now += 31_000
            harness.drain()
            harness.reason(record) shouldBe ProofCheckReason.SERVER_UNREACHABLE
            rpc.lieAboutMerkle = false
            harness.now += 61_000
            harness.drain()
            harness.reason(record) shouldBe ProofCheckReason.VERIFIED_ONCHAIN
        }

        test("a merkle branch deeper than the block's tree is refused, an honest deep tree verifies") {
            val deep = Payment(deepTree = true)
            reasonFor(deep) shouldBe ProofCheckReason.VERIFIED_ONCHAIN
            val attacked = Payment(deepTree = true)
            val rpc = FakeElectrumRpc(attacked).apply { hideTreeDepth = true }
            reasonFor(attacked, rpc = rpc) shouldBe ProofCheckReason.SERVER_UNREACHABLE
        }

        test("one payer key cannot fill the queue with outpoints that were never fetched") {
            val payer = Secp256k1KeyPair.generate()
            val payments = (1..4).map { Payment(nonce = ByteArray(8) { _ -> it.toByte() }, height = 900_000 + it) }
            val harness =
                Harness(FakeElectrumRpc(*payments.toTypedArray()), limits = VerifierLimits(maxUnprovenPerPayer = 2))
            val spam = payments.take(3).map { it.record(recordPayer = payer) }
            spam.forEach { harness.verifier.enqueue(it) }
            harness.reason(spam[2]) shouldBe ProofCheckReason.QUEUE_FULL
            val other = payments[3].record()
            harness.verifier.enqueue(other)
            harness.reason(other) shouldBe ProofCheckReason.PENDING
            harness.verifier.close()
        }

        test("a refusal per payer costs no gossip budget token") {
            val payer = Secp256k1KeyPair.generate()
            val payments = (1..3).map { Payment(nonce = ByteArray(8) { _ -> it.toByte() }, height = 900_000 + it) }
            val harness =
                Harness(
                    FakeElectrumRpc(*payments.toTypedArray()),
                    limits = VerifierLimits(maxUnprovenPerPayer = 1),
                    gossipBudget = TokenBucket(capacity = 2, perSecond = 0.0001) { 0L },
                )
            val first = payments[0].record(recordPayer = payer)
            val over = payments[1].record(recordPayer = payer)
            val other = payments[2].record()
            harness.verifier.enqueue(first)
            harness.verifier.enqueue(over)
            harness.verifier.enqueue(other)
            harness.reason(first) shouldBe ProofCheckReason.PENDING
            harness.reason(over) shouldBe ProofCheckReason.QUEUE_FULL
            // with the refusal costing a token the budget (2) would be gone by now
            harness.reason(other) shouldBe ProofCheckReason.PENDING
            harness.verifier.close()
        }

        test("the fresh queue shares always add up to the queue size, and degenerate sizes are refused") {
            val payments = (1..4).map { Payment(nonce = ByteArray(8) { _ -> it.toByte() }, height = 900_000 + it) }
            val harness =
                Harness(
                    FakeElectrumRpc(*payments.toTypedArray()),
                    limits = VerifierLimits(maxQueuedOutpoints = 2, gossipQueueShare = 0.99),
                )
            val records = payments.map { it.record() }
            records.forEach { harness.verifier.enqueue(it) }
            harness.verifier.snapshot().queueLength shouldBe 1
            harness.verifier.sweepOnce(records)
            harness.verifier.snapshot().queueLength shouldBe 2
            harness.verifier.close()

            shouldThrow<IllegalArgumentException> {
                Harness(FakeElectrumRpc(), limits = VerifierLimits(maxQueuedOutpoints = 1))
            }
            shouldThrow<IllegalArgumentException> {
                Harness(FakeElectrumRpc(), limits = VerifierLimits(gossipQueueShare = 1.0))
            }
            shouldThrow<IllegalArgumentException> {
                Harness(FakeElectrumRpc(), limits = VerifierLimits(gossipQueueShare = 0.0))
            }
        }

        test("unknown transactions keep a bounded number of retry slots, the oldest are dropped") {
            val payments = (1..3).map { Payment(nonce = ByteArray(8) { _ -> it.toByte() }, height = 900_000 + it) }
            val rpc = FakeElectrumRpc().apply { unknown = true }
            val harness = Harness(rpc, limits = VerifierLimits(maxNotFoundOutpoints = 1))
            val records = payments.map { it.record() }
            records.forEach {
                harness.check(it)
                harness.now += 1_000
            }
            harness.verifier.trackedOutpoints() shouldBe 1
            harness.reason(records[0]) shouldBe ProofCheckReason.TX_NOT_FOUND
            harness.verifier.close()
        }

        test("headers below the difficulty floor and an oversized history are not checkable") {
            val weak = Payment(bits = 0x2100ffffL)
            // easier than the floor, yet meeting its own target
            reasonFor(weak) shouldBe
                if (weak.headers.all {
                        net.lapisphilosophorum.lapisnet.chain.BlockHeaders.meetsOwnTarget(
                            net.lapisphilosophorum.lapisnet.chain.BlockHeaders
                                .parse(it),
                        )
                    }
                ) {
                    ProofCheckReason.DIFFICULTY_FLOOR
                } else {
                    ProofCheckReason.SERVER_UNREACHABLE
                }
            val payment = Payment()
            reasonFor(payment, rpc = FakeElectrumRpc(payment).apply { historyTooLarge = true }) shouldBe
                ProofCheckReason.HISTORY_TOO_LARGE
        }

        test("an unreachable server is retried 30, 60, 120 seconds later, at most hourly") {
            val payment = Payment()
            val rpc = FakeElectrumRpc(payment).apply { down = true }
            val harness = Harness(rpc)
            harness.check(payment.record()).reason shouldBe ProofCheckReason.SERVER_UNREACHABLE
            var expected = 1
            for (seconds in listOf(30, 60, 120, 240, 480, 960, 1920, 3600, 3600)) {
                harness.now += seconds * 1000L - 1
                harness.drain()
                rpc.calls shouldBe expected
                harness.now += 1
                harness.drain()
                rpc.calls shouldBe ++expected
            }
            harness.verifier.snapshot().lastErrorClass shouldBe "ElectrumRpcException"
        }

        test("without a server, or blocked by anonymity mode, nothing is contacted and nothing counts") {
            val payment = Payment()
            val record = payment.record()
            for ((mode, reason) in listOf(
                ElectrumMode.NONE to ProofCheckReason.NO_SERVER_CONFIGURED,
                ElectrumMode.BLOCKED_BY_ANONYMITY to ProofCheckReason.ANONYMITY_MODE,
            )) {
                val harness = Harness(FakeElectrumRpc(payment), mode = mode)
                harness.verifier.start { listOf(record) }
                harness.check(record).reason shouldBe reason
                LtrWeightCalculator.accumulatedWeightMsat(listOf(record), harness.verifier, BLOCK_TIME) shouldBe 0.0
                harness.clientsCreated shouldBe 0
                harness.verifier.close()
            }
        }

        test("a full queue says so and accepts the record once there is room") {
            val payments = (1..3).map { Payment(nonce = ByteArray(8) { _ -> it.toByte() }, height = 900_000 + it) }
            val harness =
                Harness(FakeElectrumRpc(*payments.toTypedArray()), limits = VerifierLimits(maxQueuedOutpoints = 4))
            val records = payments.map { it.record() }
            records.forEach { harness.verifier.enqueue(it) }
            // the newcomer is not refused: a random unfetched entry makes room, so a flood cannot lock real ones out
            harness.reason(records[2]) shouldBe ProofCheckReason.PENDING
            val evicted = records.filter { harness.reason(it) == ProofCheckReason.QUEUE_FULL }
            evicted.size shouldBe 1
            harness.drain()
            harness.check(evicted.single()).reason shouldBe ProofCheckReason.VERIFIED_ONCHAIN
        }

        test("a flood of free records re-offered by every sweep cannot keep a real payment out for good") {
            val real = Payment()
            val spam = (1..120).map { Payment().record() }
            // the real record sits last in the sweep order, the worst place
            val records = spam + real.record()
            val limits = VerifierLimits(maxQueuedOutpoints = 8, maxNotFoundOutpoints = 4)
            val harness = Harness(FakeElectrumRpc(real), limits = limits)
            // the flood arrives by gossip once and fills the queue
            spam.forEach { harness.verifier.enqueue(it) }

            var sweeps = 0
            while (harness.reason(records.last()) != ProofCheckReason.VERIFIED_ONCHAIN && sweeps < 60) {
                harness.verifier.sweepOnce(records)
                harness.drain()
                harness.now += 60_000
                sweeps++
            }
            harness.reason(records.last()) shouldBe ProofCheckReason.VERIFIED_ONCHAIN
            sweeps shouldBeLessThan 60
            harness.verifier.close()
        }

        test("continuous gossip arrivals cannot keep an evicted real payment out of the sweep") {
            val real = Payment()
            val realRecord = real.record()
            val limits = VerifierLimits(maxQueuedOutpoints = 8, maxNotFoundOutpoints = 4)
            val harness = Harness(FakeElectrumRpc(real), limits = limits)
            // the real record arrives first by gossip, then a flood faster than the worker evicts it again
            harness.verifier.enqueue(realRecord)
            // the index keeps the newest 60 unproven records, in insertion order, and the sweep reads it in that order
            val window = 60
            val seen = ArrayDeque(listOf(realRecord))
            var rounds = 0
            while (harness.reason(realRecord) != ProofCheckReason.VERIFIED_ONCHAIN && rounds < 400) {
                // the flood never stops
                repeat(10) {
                    val spam = Payment().record()
                    seen.addLast(spam)
                    if (seen.size > window) seen.removeFirst()
                    harness.verifier.enqueue(spam)
                }
                harness.verifier.sweepOnce(seen.toList())
                repeat(2) { harness.verifier.runDueJob() }
                harness.now += 60_000
                rounds++
            }
            harness.reason(realRecord) shouldBe ProofCheckReason.VERIFIED_ONCHAIN
            rounds shouldBeLessThan 400
            harness.verifier.close()
        }

        test("the sweep rotates through the records and reaches the last one within one round trip") {
            val payments = (1..10).map { Payment(nonce = ByteArray(8) { _ -> it.toByte() }, height = 900_000 + it) }
            // a sweep share of 4 places: ten records need three sweeps, whatever their order
            val harness =
                Harness(FakeElectrumRpc(*payments.toTypedArray()), limits = VerifierLimits(maxQueuedOutpoints = 8))
            val records = payments.map { it.record() }
            repeat(3) {
                harness.verifier.sweepOnce(records)
                harness.drain()
            }
            records.forEach { harness.reason(it) shouldBe ProofCheckReason.VERIFIED_ONCHAIN }
            // a sweep that stopped at a full share goes on with the record that did not fit, not with the first
            val again =
                Harness(FakeElectrumRpc(*payments.toTypedArray()), limits = VerifierLimits(maxQueuedOutpoints = 8))
            again.verifier.sweepOnce(records)
            again.verifier.sweepOnce(records)
            records.take(4).forEach { again.reason(it) shouldBe ProofCheckReason.PENDING }
            // only the record that did not fit is marked; the sweep stopped there and never looked at the rest
            again.reason(records[4]) shouldBe ProofCheckReason.QUEUE_FULL
            again.drain()
            again.verifier.sweepOnce(records)
            records.drop(4).take(4).forEach { again.reason(it) shouldBe ProofCheckReason.PENDING }
            harness.verifier.close()
            again.verifier.close()
        }

        test("the sweep share is served first in first out") {
            val payments = (1..4).map { Payment(nonce = ByteArray(8) { _ -> it.toByte() }, height = 900_000 + it) }
            val harness =
                Harness(FakeElectrumRpc(*payments.toTypedArray()), limits = VerifierLimits(maxQueuedOutpoints = 8))
            val records = payments.map { it.record() }
            harness.verifier.sweepOnce(records)
            records.forEachIndexed { done, _ ->
                harness.verifier.runDueJob() shouldBe true
                records.forEachIndexed { index, record ->
                    val expected = if (index <= done) ProofCheckReason.VERIFIED_ONCHAIN else ProofCheckReason.PENDING
                    harness.reason(record) shouldBe expected
                }
            }
            harness.verifier.close()
        }

        test("the sweep share is served at least every third job, whatever else waits") {
            val gossip = (1..4).map { Payment(nonce = ByteArray(8) { _ -> it.toByte() }, height = 900_000 + it) }
            val sweep = (5..8).map { Payment(nonce = ByteArray(8) { _ -> it.toByte() }, height = 900_000 + it) }
            val retry = Payment(nonce = ByteArray(8) { 42 }, height = 900_042)
            val rpc = FakeElectrumRpc(*(gossip + sweep + retry).toTypedArray())
            val harness = Harness(rpc, limits = VerifierLimits(maxQueuedOutpoints = 8))
            // one retry that is due again
            rpc.down = true
            harness.check(retry.record())
            rpc.down = false
            harness.now += 3_600_000
            val gossipRecords = gossip.map { it.record() }
            val sweepRecords = sweep.map { it.record() }
            gossipRecords.forEach { harness.verifier.enqueue(it) }
            harness.verifier.sweepOnce(sweepRecords)

            for (jobs in 1..9) {
                harness.verifier.runDueJob() shouldBe true
                val served = sweepRecords.count { harness.reason(it) == ProofCheckReason.VERIFIED_ONCHAIN }
                (served >= jobs / 3) shouldBe true
            }
            harness.verifier.close()
        }

        test("gossip arrivals of new outpoints are budgeted, the excess waits for the sweep") {
            val payments = (1..5).map { Payment(nonce = ByteArray(8) { _ -> it.toByte() }, height = 900_000 + it) }
            val harness =
                Harness(
                    FakeElectrumRpc(*payments.toTypedArray()),
                    gossipBudget = TokenBucket(capacity = 2, perSecond = 0.0001) { 0L },
                )
            val records = payments.map { it.record() }
            records.forEach { harness.verifier.enqueue(it) }
            records.take(2).forEach { harness.reason(it) shouldBe ProofCheckReason.PENDING }
            records.drop(2).forEach { harness.reason(it) shouldBe ProofCheckReason.QUEUE_FULL }
            harness.verifier.sweepOnce(records)
            records.forEach { harness.reason(it) shouldBe ProofCheckReason.PENDING }
            harness.drain()
            records.forEach { harness.reason(it) shouldBe ProofCheckReason.VERIFIED_ONCHAIN }
            harness.verifier.close()
        }

        test("a sweep only fills free places, it never evicts a queued record") {
            val payments = (1..3).map { Payment(nonce = ByteArray(8) { _ -> it.toByte() }, height = 900_000 + it) }
            val harness =
                Harness(FakeElectrumRpc(*payments.toTypedArray()), limits = VerifierLimits(maxQueuedOutpoints = 4))
            val records = payments.map { it.record() }
            harness.verifier.sweepOnce(records)
            records.take(2).forEach { harness.reason(it) shouldBe ProofCheckReason.PENDING }
            harness.reason(records[2]) shouldBe ProofCheckReason.QUEUE_FULL
            harness.verifier.sweepOnce(records)
            records.take(2).forEach { harness.reason(it) shouldBe ProofCheckReason.PENDING }
            harness.verifier.close()
        }

        test("fake rivals cannot crowd out the genuine record of a payment") {
            val payment = Payment()
            val harness = Harness(FakeElectrumRpc(payment), limits = VerifierLimits(maxCandidatesPerOutpoint = 2))
            val fakes = (1..3).map { payment.record(recordPayer = Secp256k1KeyPair.generate()) }
            fakes.forEach { harness.check(it) }
            harness.check(payment.record()).reason shouldBe ProofCheckReason.VERIFIED_ONCHAIN
        }

        test("fake rivals queued before the first fetch only postpone the genuine record") {
            // 0: still in the mempool, so a place is freed by displacing a misfit; null: confirmed at once
            listOf(0, null).forEach { height ->
                val payment = Payment()
                val rpc = FakeElectrumRpc(payment).apply { reportedHeight = height }
                val harness = Harness(rpc, limits = VerifierLimits(maxCandidatesPerOutpoint = 2))
                val fakes = (1..2).map { payment.record(recordPayer = Secp256k1KeyPair.generate()) }
                val genuine = payment.record()
                val records = fakes + genuine

                harness.verifier.sweepOnce(records)
                harness.reason(genuine) shouldBe ProofCheckReason.QUEUE_FULL
                harness.drain()
                harness.verifier.sweepOnce(records)
                harness.drain()
                rpc.reportedHeight = null
                harness.now += 3_600_000
                harness.drain()

                harness.reason(genuine) shouldBe ProofCheckReason.VERIFIED_ONCHAIN
                fakes.forEach { harness.reason(it) shouldBe ProofCheckReason.BINDING_MISMATCH }
                harness.verifier.close()
            }
        }

        test("requests are rate limited to a burst and then one per second") {
            val payment = Payment()
            val harness = Harness(FakeElectrumRpc(payment), burst = 2)
            harness.check(payment.record())
            harness.slept shouldBe 3_000L
        }

        test("a hanging request is abandoned at the job timeout and status reads never block") {
            val payment = Payment()
            val rpc = FakeElectrumRpc(payment).apply { hangMillis = 500 }
            val harness = Harness(rpc, limits = VerifierLimits(jobTimeoutMillis = 100))
            val record = payment.record()
            harness.verifier.enqueue(record)
            val worker = Thread { kotlinx.coroutines.runBlocking { harness.verifier.runDueJob() } }
            worker.start()
            Thread.sleep(100)
            val started = System.nanoTime()
            harness.reason(record)
            ((System.nanoTime() - started) / 1_000_000).toInt() shouldBeLessThan 200
            worker.join(5_000)
            harness.reason(record) shouldBe ProofCheckReason.SERVER_UNREACHABLE
            rpc.calls shouldBe 1
            harness.verifier.close()
        }

        test("start checks what the sweep finds and close stops the worker and the client") {
            val payment = Payment()
            val rpc = FakeElectrumRpc(payment)
            val harness = Harness(rpc)
            val record = payment.record()
            harness.verifier.start { listOf(record) }
            val deadline = System.currentTimeMillis() + 30_000
            while (harness.reason(record) != ProofCheckReason.VERIFIED_ONCHAIN &&
                System.currentTimeMillis() < deadline
            ) {
                Thread.sleep(20)
            }
            harness.reason(record) shouldBe ProofCheckReason.VERIFIED_ONCHAIN
            harness.verifier.close()
            rpc.closed shouldBe true
        }

        test("Lightning records are verified without any verifier or server") {
            val record =
                LtrRecord.create(
                    Secp256k1KeyPair.generate(),
                    chainCid(),
                    Secp256k1KeyPair.generate().publicKey,
                    initialValueMsat = 1_000,
                    proof = LightningProof(ByteArray(32), ByteArray(32), "lnbc1example"),
                )
            val harness = Harness(FakeElectrumRpc(), mode = ElectrumMode.NONE)
            harness.reason(record) shouldBe ProofCheckReason.LIGHTNING
            LtrProofStatusProvider.WITHOUT_VERIFIER.statusOf(record).check shouldBe ProofCheck.VERIFIED
            LtrProofStatusProvider.WITHOUT_VERIFIER.statusOf(Payment().record()).check shouldBe
                ProofCheck.NOT_CHECKABLE
        }

        test("the commitment format is frozen") {
            val payer =
                net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
                    .generate()
                    .publicKey
            val viewId = PLACEHOLDER_FOR_TEST
            val payload = OnChainCommitment.payload(chainCid(), viewId, payer, ByteArray(8))
            val expected =
                java.security.MessageDigest.getInstance("SHA-256").digest(
                    "LapisNet:virtus-ltr-onchain:v1".toByteArray() + byteArrayOf(0, 36) + chainCid().toBytes() +
                        viewId.bytes + payer.bytes + ByteArray(8),
                )
            payload.size shouldBe 36
            payload.toList() shouldBe ("LNV1".toByteArray() + expected).toList()
            OnChainCommitment.opReturnScript(payload).take(2) shouldBe listOf<Byte>(0x6a, 0x24)
            OnChainCommitment.paymentScriptPubKey(viewId).take(2) shouldBe listOf<Byte>(0, 0x14)
        }

        test("verified results survive a flood of cheap results, in memory and in the state file") {
            val real = Payment()
            val realHarness = Harness(FakeElectrumRpc(real), limits = VerifierLimits(maxStatuses = 4))
            val record = real.record()
            realHarness.check(record).reason shouldBe ProofCheckReason.VERIFIED_ONCHAIN
            repeat(20) {
                val spam = Payment(recipientScript = ByteArray(22) { _ -> 3 }).record()
                realHarness.verifier.enqueue(spam)
                realHarness.drain()
            }
            realHarness.reason(record) shouldBe ProofCheckReason.VERIFIED_ONCHAIN
            realHarness.verifier.close()
        }

        test("the state file keeps verified results when it overflows with negative ones") {
            val file = Files.createTempDirectory("chain-store-verified").resolve(LTR_CHAIN_VERIFICATION_FILE)
            val store = ChainVerificationStore(file, maxEntries = 3)

            fun put(
                n: Int,
                reason: ProofCheckReason,
            ) {
                val id = LtrContentId(ByteArray(32) { _ -> n.toByte() })
                store.put(StoredResult(Outpoint("ab".repeat(32), n), id, id.toHex(), reason, 5))
            }
            put(1, ProofCheckReason.VERIFIED_ONCHAIN)
            (2..50).forEach { put(it, ProofCheckReason.WRONG_RECIPIENT) }
            store.flush()
            val loaded = ChainVerificationStore(file, 3).load()
            loaded.size shouldBe 3
            loaded.first().reason shouldBe ProofCheckReason.VERIFIED_ONCHAIN
            loaded.map { it.outpoint.vout } shouldBe listOf(1, 49, 50)
            // only verified ones left: then the oldest verified goes
            (51..53).forEach { put(it, ProofCheckReason.VERIFIED_ONCHAIN) }
            store.flush()
            ChainVerificationStore(file, 3).load().map { it.outpoint.vout } shouldBe listOf(51, 52, 53)
        }

        test("the state file skips broken lines, is capped and never overwrites a foreign file") {
            val dir = Files.createTempDirectory("chain-store")
            val file = dir.resolve(LTR_CHAIN_VERIFICATION_FILE)
            val store = ChainVerificationStore(file, maxEntries = 2)
            (1..3).forEach {
                val id = LtrContentId(ByteArray(32) { _ -> it.toByte() })
                store.put(StoredResult(Outpoint("ab".repeat(32), it), id, id.toHex(), ProofCheckReason.EXPIRED, 5))
            }
            store.flush()
            ChainVerificationStore(file, 2).load().map { it.outpoint.vout } shouldBe listOf(2, 3)
            Files.writeString(file, "garbage\n" + "x".repeat(50) + "\n", java.nio.file.StandardOpenOption.APPEND)
            ChainVerificationStore(file, 3).load().size shouldBe 2
            Files.list(dir).use { it.count() } shouldBe 1L

            Files.writeString(file, "somebody else's data\n")
            val foreign = ChainVerificationStore(file)
            foreign.load() shouldBe emptyList()
            val id = LtrContentId(ByteArray(32))
            foreign.put(StoredResult(Outpoint("cd".repeat(32), 0), id, id.toHex(), ProofCheckReason.EXPIRED, 0))
            foreign.flush()
            Files.readString(file) shouldBe "somebody else's data\n"
        }
    })

private val PLACEHOLDER_FOR_TEST = Secp256k1KeyPair.generate().publicKey
