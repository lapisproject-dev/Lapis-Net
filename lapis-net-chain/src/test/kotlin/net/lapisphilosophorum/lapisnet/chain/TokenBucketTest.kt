package net.lapisphilosophorum.lapisnet.chain

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe

class TokenBucketTest :
    FunSpec({
        test("a burst up to the capacity, then the refill rate") {
            var now = 0L
            val bucket = TokenBucket(capacity = 3, perSecond = 1.0) { now }
            repeat(3) { bucket.tryTake() shouldBe 0L }
            bucket.tryTake() shouldBe 1_000L
            now += 1_000
            bucket.tryTake() shouldBe 0L
            bucket.tryTake() shouldBe 1_000L
            now += 10_000
            repeat(3) { bucket.tryTake() shouldBe 0L }
            bucket.tryTake() shouldBe 1_000L
        }
    })
