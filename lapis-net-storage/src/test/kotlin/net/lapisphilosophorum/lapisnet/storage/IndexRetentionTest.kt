package net.lapisphilosophorum.lapisnet.storage

import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import java.time.Duration

class IndexRetentionTest :
    FunSpec({
        val retention = IndexRetention(Duration.ofSeconds(1_000), Duration.ofMinutes(5))
        val now = 10_000L

        test("an entry exactly at maxAge is kept, one second older is expired") {
            retention.isExpired(now - 1_000, now) shouldBe false
            retention.isExpired(now - 1_001, now) shouldBe true
        }

        test("a timestamp that is not in the past never expires") {
            retention.isExpired(now, now) shouldBe false
            retention.isExpired(now + 1, now) shouldBe false
            retention.isExpired(now + 300, now) shouldBe false
            retention.isExpired(Long.MAX_VALUE, now) shouldBe false
        }

        test("extreme timestamps do not overflow or throw") {
            retention.isExpired(Long.MIN_VALUE, now) shouldBe true
            retention.isExpired(Long.MIN_VALUE, Long.MAX_VALUE) shouldBe true
            retention.isExpired(-1, Long.MAX_VALUE) shouldBe true
            retention.isExpired(0, Long.MIN_VALUE) shouldBe false
        }

        test("NONE never expires anything") {
            IndexRetention.NONE.isExpired(Long.MIN_VALUE, Long.MAX_VALUE) shouldBe false
            IndexRetention.NONE.isExpired(0, 1_000_000_000_000) shouldBe false
        }

        test("the defaults are the documented ones") {
            IndexRetention.LTR_DEFAULT.maxAge shouldBe Duration.ofDays(420)
            IndexRetention.KARMA_DEFAULT.maxAge shouldBe Duration.ofDays(730)
            IndexRetention.LTR_DEFAULT.maxClockSkew shouldBe Duration.ofMinutes(5)
        }

        test("an invalid configuration is refused") {
            shouldThrow<IllegalArgumentException> { IndexRetention(Duration.ZERO) }
            shouldThrow<IllegalArgumentException> { IndexRetention(Duration.ofSeconds(-1)) }
            shouldThrow<IllegalArgumentException> { IndexRetention(Duration.ofDays(1), Duration.ofSeconds(-1)) }
        }
    })
