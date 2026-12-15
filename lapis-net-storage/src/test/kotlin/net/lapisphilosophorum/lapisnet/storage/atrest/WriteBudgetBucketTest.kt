package net.lapisphilosophorum.lapisnet.storage.atrest

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe

class WriteBudgetBucketTest :
    FunSpec({
        test("the burst is spent, then refilled at the rate and never beyond the burst") {
            var now = 0L
            val bucket = WriteBudgetBucket(100, 300) { now }
            bucket.tryTake(200) shouldBe true
            bucket.tryTake(200) shouldBe false
            bucket.tryTake(100) shouldBe true
            bucket.tryTake(1) shouldBe false
            now += 1_000_000_000
            bucket.tryTake(101) shouldBe false
            bucket.tryTake(100) shouldBe true
            now += 3_600_000_000_000
            bucket.tryTake(300) shouldBe true
            bucket.tryTake(1) shouldBe false
        }

        test("a cost above the burst passes once the bucket is full and overdraws it") {
            var now = 0L
            val bucket = WriteBudgetBucket(100, 100) { now }
            bucket.tryTake(250) shouldBe true
            now += 1_000_000_000
            bucket.tryTake(1) shouldBe false
            now += 1_600_000_000
            bucket.tryTake(100) shouldBe true
        }
    })
