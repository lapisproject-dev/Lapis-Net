package net.lapisphilosophorum.lapisnet.virtus

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.networking.deriveLibp2pPeerId

private fun peer() = DualKeyIdentity.generate().deriveLibp2pPeerId()

class OnChainIntakeLimiterTest :
    FunSpec({
        test("one peer gets its burst and then one arrival per minute") {
            var now = 0L
            val limiter = OnChainIntakeLimiter(clockMillis = { now })
            val a = peer()
            repeat(4) { limiter.tryAdmit(a) shouldBe true }
            limiter.tryAdmit(a) shouldBe false
            now += 59_000
            limiter.tryAdmit(a) shouldBe false
            now += 1_000
            limiter.tryAdmit(a) shouldBe true
            limiter.tryAdmit(a) shouldBe false
            limiter.refusedCount() shouldBe 3L
        }

        test("the global budget holds across peers and refills with the clock") {
            var now = 0L
            val limiter = OnChainIntakeLimiter(clockMillis = { now })
            val peers = List(10) { peer() }
            // 20 global tokens, 4 per peer: five peers use them up
            var admitted = 0
            for (p in peers) repeat(4) { if (limiter.tryAdmit(p)) admitted++ }
            admitted shouldBe 20
            limiter.tryAdmit(peers.last()) shouldBe false
            // 3 per minute globally
            now += 60_000
            peers.count { limiter.tryAdmit(it) } shouldBe 3
        }

        test("a refused peer does not spend a global token") {
            var now = 0L
            val limiter = OnChainIntakeLimiter(globalBurst = 5, clockMillis = { now })
            val greedy = peer()
            repeat(4) { limiter.tryAdmit(greedy) shouldBe true }
            // the peer bucket is empty, so these are refused and must leave the one global token untouched
            repeat(50) { limiter.tryAdmit(greedy) shouldBe false }
            limiter.tryAdmit(peer()) shouldBe true
        }

        test("the number of tracked peers is bounded, the least recently used is forgotten") {
            var now = 0L
            val limiter =
                OnChainIntakeLimiter(
                    globalPerMinute = 6_000.0,
                    globalBurst = 1_000,
                    maxTrackedPeers = 2,
                    clockMillis = { now },
                )
            val a = peer()
            repeat(4) { limiter.tryAdmit(a) shouldBe true }
            limiter.tryAdmit(a) shouldBe false
            limiter.tryAdmit(peer())
            limiter.tryAdmit(peer())
            // a was dropped from the table and starts afresh
            limiter.tryAdmit(a) shouldBe true
        }
    })
