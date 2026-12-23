package net.lapisphilosophorum.lapisnet.virtus

import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.libp2p.core.PeerId
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
import java.util.concurrent.CyclicBarrier
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread
import kotlin.time.Duration.Companion.seconds

private fun peer(): PeerId = PeerId.random()

private fun key(): Secp256k1PublicKey = Secp256k1KeyPair.generate().publicKey

private fun OnChainIntakeLimiter.admitted(
    from: PeerId,
    payer: Secp256k1PublicKey,
): Boolean =
    tryAdmit(from, payer).let {
        it == IntakeAdmission.ADMITTED_OPEN || it == IntakeAdmission.ADMITTED_RESERVED
    }

/** Uses up the open share with fresh publishers and fresh unknown payers (burst 14 by default). */
private fun OnChainIntakeLimiter.drainOpen(count: Int = OnChainIntakeLimiter.DEFAULT_OPEN_BURST) {
    repeat(count) { tryAdmit(peer(), key()) shouldBe IntakeAdmission.ADMITTED_OPEN }
}

class OnChainIntakeLimiterTest :
    FunSpec({
        test("one publisher gets its burst and then one arrival per minute") {
            var now = 0L
            val limiter = OnChainIntakeLimiter(clockMillis = { now })
            val a = peer()
            val payer = key()
            repeat(4) { limiter.tryAdmit(a, payer) shouldBe IntakeAdmission.ADMITTED_OPEN }
            limiter.tryAdmit(a, payer) shouldBe IntakeAdmission.REFUSED_PEER
            now += 59_000
            limiter.tryAdmit(a, payer) shouldBe IntakeAdmission.REFUSED_PEER
            now += 1_000
            limiter.tryAdmit(a, payer) shouldBe IntakeAdmission.ADMITTED_OPEN
            limiter.tryAdmit(a, payer) shouldBe IntakeAdmission.REFUSED_PEER
            limiter.refusals() shouldBe IntakeRefusals(peer = 3, open = 0, reserved = 0)
            limiter.refusedCount() shouldBe 3L
        }

        test("an unknown payer is admitted up to the open burst, then refused, and the counters add up") {
            val limiter = OnChainIntakeLimiter(clockMillis = { 0L })
            limiter.drainOpen()
            repeat(3) { limiter.tryAdmit(peer(), key()) shouldBe IntakeAdmission.REFUSED_OPEN }
            limiter.refusals() shouldBe IntakeRefusals(peer = 0, open = 3, reserved = 0)
            limiter.refusals().total shouldBe 3L
        }

        test("the open share refills with the clock: two per minute") {
            var now = 0L
            val limiter = OnChainIntakeLimiter(clockMillis = { now })
            limiter.drainOpen()
            now += 60_000
            val results = List(5) { limiter.tryAdmit(peer(), key()) }
            results.count { it == IntakeAdmission.ADMITTED_OPEN } shouldBe 2
        }

        test("a payer in good standing draws from the reserve when the open share is empty") {
            val good = key()
            val limiter = OnChainIntakeLimiter(clockMillis = { 0L })
            limiter.standing = OnChainIntakeStanding { it == good }
            limiter.drainOpen()
            limiter.tryAdmit(peer(), good) shouldBe IntakeAdmission.ADMITTED_RESERVED
        }

        test("an unknown payer never draws from the reserve, so good payers still get their share") {
            val goodA = key()
            val goodB = key()
            val limiter = OnChainIntakeLimiter(clockMillis = { 0L })
            limiter.standing = OnChainIntakeStanding { it == goodA || it == goodB }
            limiter.drainOpen()
            // an attack with many fresh publishers and fresh identities
            repeat(200) { limiter.tryAdmit(peer(), key()) shouldBe IntakeAdmission.REFUSED_OPEN }
            // the reserve (burst 6) was untouched: payer A gets its per-payer burst of 4, payer B the remaining 2
            repeat(4) { limiter.tryAdmit(peer(), goodA) shouldBe IntakeAdmission.ADMITTED_RESERVED }
            limiter.tryAdmit(peer(), goodA) shouldBe IntakeAdmission.REFUSED_RESERVED
            repeat(2) { limiter.tryAdmit(peer(), goodB) shouldBe IntakeAdmission.ADMITTED_RESERVED }
            limiter.tryAdmit(peer(), goodB) shouldBe IntakeAdmission.REFUSED_RESERVED
            limiter.refusals().reserved shouldBe 2L
        }

        test("a lookup that throws, no bound source and a false answer all end in REFUSED_OPEN") {
            val payer = key()
            val none = OnChainIntakeLimiter(clockMillis = { 0L })
            none.drainOpen()
            none.tryAdmit(peer(), payer) shouldBe IntakeAdmission.REFUSED_OPEN

            val throwing = OnChainIntakeLimiter(clockMillis = { 0L })
            throwing.standing = OnChainIntakeStanding { error("boom") }
            throwing.drainOpen()
            throwing.tryAdmit(peer(), payer) shouldBe IntakeAdmission.REFUSED_OPEN

            val no = OnChainIntakeLimiter(clockMillis = { 0L })
            no.standing = OnChainIntakeStanding { false }
            no.drainOpen()
            no.tryAdmit(peer(), payer) shouldBe IntakeAdmission.REFUSED_OPEN
        }

        test("standing that is lost is noticed at the next arrival") {
            val payer = key()
            var good = true
            val limiter = OnChainIntakeLimiter(clockMillis = { 0L })
            limiter.standing = OnChainIntakeStanding { good }
            limiter.drainOpen()
            limiter.tryAdmit(peer(), payer) shouldBe IntakeAdmission.ADMITTED_RESERVED
            good = false
            limiter.tryAdmit(peer(), payer) shouldBe IntakeAdmission.REFUSED_OPEN
        }

        test("the per-publisher limit also holds for a payer in good standing") {
            val goodA = key()
            val goodB = key()
            val limiter = OnChainIntakeLimiter(clockMillis = { 0L })
            limiter.standing = OnChainIntakeStanding { it == goodA || it == goodB }
            limiter.drainOpen()
            val publisher = peer()
            repeat(2) {
                limiter.tryAdmit(publisher, goodA) shouldBe IntakeAdmission.ADMITTED_RESERVED
                limiter.tryAdmit(publisher, goodB) shouldBe IntakeAdmission.ADMITTED_RESERVED
            }
            // the reserve still has two tokens and both payers have burst left, but the publisher has used its four
            limiter.tryAdmit(publisher, goodA) shouldBe IntakeAdmission.REFUSED_PEER
        }

        test("the per-payer limit holds over any number of publisher keys: four, then one per four minutes") {
            var now = 0L
            val good = key()
            val limiter = OnChainIntakeLimiter(clockMillis = { now })
            limiter.standing = OnChainIntakeStanding { it == good }
            limiter.drainOpen()
            val results = List(10) { limiter.tryAdmit(peer(), good) }
            results.count { it == IntakeAdmission.ADMITTED_RESERVED } shouldBe 4
            results.count { it == IntakeAdmission.REFUSED_RESERVED } shouldBe 6
            // the reserve (refilled by 1 per minute) has tokens again, but the payer's own bucket only gets 0.25 per minute
            now += 60_000
            limiter.drainOpen(2)
            limiter.tryAdmit(peer(), good) shouldBe IntakeAdmission.REFUSED_RESERVED
            now += 3 * 60_000
            // four minutes after the burst: one token for the payer; the open share is drained again
            limiter.drainOpen(6)
            limiter.tryAdmit(peer(), good) shouldBe IntakeAdmission.ADMITTED_RESERVED
            limiter.tryAdmit(peer(), good) shouldBe IntakeAdmission.REFUSED_RESERVED
        }

        test("a refusal spends no token in any bucket") {
            val good = key()
            var isGood = false
            val limiter = OnChainIntakeLimiter(clockMillis = { 0L })
            limiter.standing = OnChainIntakeStanding { isGood }
            limiter.drainOpen()
            val publisher = peer()
            repeat(50) { limiter.tryAdmit(publisher, good) shouldBe IntakeAdmission.REFUSED_OPEN }
            isGood = true
            // publisher bucket, reserve and payer bucket are all still full
            repeat(4) { limiter.tryAdmit(publisher, good) shouldBe IntakeAdmission.ADMITTED_RESERVED }
            limiter.tryAdmit(publisher, good) shouldBe IntakeAdmission.REFUSED_PEER
        }

        test("the standing lookup runs only when the open share cannot serve the arrival") {
            val calls = AtomicInteger()
            val limiter = OnChainIntakeLimiter(clockMillis = { 0L })
            limiter.standing =
                OnChainIntakeStanding {
                    calls.incrementAndGet()
                    false
                }
            // open tokens available: never asked; this publisher spends its whole burst of four
            val greedy = peer()
            repeat(4) { limiter.tryAdmit(greedy, key()) shouldBe IntakeAdmission.ADMITTED_OPEN }
            limiter.drainOpen(OnChainIntakeLimiter.DEFAULT_OPEN_BURST - 4)
            calls.get() shouldBe 0
            // open empty: asked once per arrival that gets past the publisher check
            repeat(3) { limiter.tryAdmit(peer(), key()) }
            calls.get() shouldBe 3
            // a publisher with an empty bucket is refused before any lookup
            repeat(10) { limiter.tryAdmit(greedy, key()) shouldBe IntakeAdmission.REFUSED_PEER }
            calls.get() shouldBe 3
        }

        test("the lookup does not run under the limiter's lock").config(timeout = 60.seconds) {
            val limiter = OnChainIntakeLimiter(clockMillis = { 0L })
            var seen: IntakeRefusals? = null
            limiter.standing =
                OnChainIntakeStanding {
                    // would deadlock the other thread if the lock were held across the lookup
                    val t = thread { seen = limiter.refusals() }
                    t.join(20_000)
                    t.isAlive shouldBe false
                    false
                }
            limiter.drainOpen()
            limiter.tryAdmit(peer(), key()) shouldBe IntakeAdmission.REFUSED_OPEN
            (seen != null) shouldBe true
        }

        test("the tracked tables are bounded: the least recently used publisher and payer are forgotten") {
            val limiter =
                OnChainIntakeLimiter(
                    openPerMinute = 6_000.0,
                    openBurst = 1_000,
                    maxTrackedPeers = 2,
                    clockMillis = { 0L },
                )
            val a = peer()
            repeat(4) { limiter.tryAdmit(a, key()) shouldBe IntakeAdmission.ADMITTED_OPEN }
            limiter.tryAdmit(a, key()) shouldBe IntakeAdmission.REFUSED_PEER
            limiter.tryAdmit(peer(), key())
            limiter.tryAdmit(peer(), key())
            // a was dropped from the table and starts afresh
            limiter.tryAdmit(a, key()) shouldBe IntakeAdmission.ADMITTED_OPEN

            val goods = List(3) { key() }
            val standingLimited =
                OnChainIntakeLimiter(
                    reservedPerMinute = 6_000.0,
                    reservedBurst = 1_000,
                    openBurst = 1,
                    maxTrackedStanding = 2,
                    clockMillis = { 0L },
                )
            standingLimited.standing = OnChainIntakeStanding { it in goods }
            standingLimited.drainOpen(1)
            repeat(4) { standingLimited.tryAdmit(peer(), goods[0]) shouldBe IntakeAdmission.ADMITTED_RESERVED }
            standingLimited.tryAdmit(peer(), goods[0]) shouldBe IntakeAdmission.REFUSED_RESERVED
            standingLimited.tryAdmit(peer(), goods[1]) shouldBe IntakeAdmission.ADMITTED_RESERVED
            standingLimited.tryAdmit(peer(), goods[2]) shouldBe IntakeAdmission.ADMITTED_RESERVED
            // goods[0] was dropped and starts afresh
            standingLimited.tryAdmit(peer(), goods[0]) shouldBe IntakeAdmission.ADMITTED_RESERVED
        }

        test("fresh unknown payers do not enter the per-payer table") {
            val good = key()
            val limiter = OnChainIntakeLimiter(maxTrackedStanding = 1, clockMillis = { 0L })
            limiter.standing = OnChainIntakeStanding { it == good }
            limiter.drainOpen()
            repeat(4) { limiter.tryAdmit(peer(), good) shouldBe IntakeAdmission.ADMITTED_RESERVED }
            // a flood of unknown identities must not push the good payer's bucket out of the table of size 1
            repeat(500) { limiter.tryAdmit(peer(), key()) shouldBe IntakeAdmission.REFUSED_OPEN }
            limiter.tryAdmit(peer(), good) shouldBe IntakeAdmission.REFUSED_RESERVED
        }

        test("invalid parameters are rejected") {
            shouldThrow<IllegalArgumentException> { OnChainIntakeLimiter(openPerMinute = 0.0) }
            shouldThrow<IllegalArgumentException> { OnChainIntakeLimiter(reservedPerMinute = Double.NaN) }
            shouldThrow<IllegalArgumentException> {
                OnChainIntakeLimiter(
                    perStandingPerMinute = Double.POSITIVE_INFINITY,
                )
            }
            shouldThrow<IllegalArgumentException> { OnChainIntakeLimiter(perPeerPerMinute = -1.0) }
            shouldThrow<IllegalArgumentException> { OnChainIntakeLimiter(openBurst = 0) }
            shouldThrow<IllegalArgumentException> { OnChainIntakeLimiter(reservedBurst = 0) }
            shouldThrow<IllegalArgumentException> { OnChainIntakeLimiter(perStandingBurst = 0) }
            shouldThrow<IllegalArgumentException> { OnChainIntakeLimiter(perPeerBurst = 0) }
            shouldThrow<IllegalArgumentException> { OnChainIntakeLimiter(maxTrackedPeers = 0) }
            shouldThrow<IllegalArgumentException> { OnChainIntakeLimiter(maxTrackedStanding = 0) }
        }

        test("over an hour the total admitted never exceeds burst plus rate, whatever arrives") {
            var now = 0L
            val goods = List(3) { key() }
            val limiter = OnChainIntakeLimiter(clockMillis = { now })
            limiter.standing = OnChainIntakeStanding { it in goods }
            var admitted = 0
            repeat(60) {
                repeat(30) { if (limiter.admitted(peer(), key())) admitted++ }
                goods.forEach { g -> repeat(3) { if (limiter.admitted(peer(), g)) admitted++ } }
                now += 60_000
            }
            val ceiling = OnChainIntakeLimiter.TOTAL_BURST + (OnChainIntakeLimiter.TOTAL_PER_MINUTE * 60).toInt()
            (admitted <= ceiling) shouldBe true
            // and the budget is really used, nothing is lost to the split
            (admitted >= (OnChainIntakeLimiter.TOTAL_PER_MINUTE * 59).toInt()) shouldBe true
        }

        test("eight threads together never get more than the burst").config(timeout = 120.seconds) {
            val goods = List(8) { key() }
            val limiter = OnChainIntakeLimiter(clockMillis = { 0L })
            limiter.standing = OnChainIntakeStanding { it in goods }
            val admitted = AtomicInteger()
            val barrier = CyclicBarrier(8)
            val threads =
                goods.map { g ->
                    thread {
                        barrier.await()
                        repeat(100) {
                            if (limiter.admitted(peer(), if (it % 2 == 0) g else key())) admitted.incrementAndGet()
                        }
                    }
                }
            threads.forEach { it.join() }
            admitted.get() shouldBe OnChainIntakeLimiter.TOTAL_BURST
        }
    })
