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

        test("an entry exactly maxFutureOffset ahead is kept, one second more is too far ahead") {
            retention.isTooFarAhead(now + 86_400, now) shouldBe false
            retention.isTooFarAhead(now + 86_401, now) shouldBe true
            retention.isTooFarAhead(now, now) shouldBe false
            retention.isTooFarAhead(now - 1, now) shouldBe false
            retention.isTooFarAhead(now - 1_000_000, now) shouldBe false
        }

        test("isTooFarAhead does not overflow or throw on extreme timestamps") {
            retention.isTooFarAhead(Long.MAX_VALUE, Long.MIN_VALUE) shouldBe true
            retention.isTooFarAhead(Long.MIN_VALUE, Long.MAX_VALUE) shouldBe false
            retention.isTooFarAhead(Long.MAX_VALUE, Long.MAX_VALUE) shouldBe false
            retention.isTooFarAhead(0, Long.MIN_VALUE) shouldBe true
        }

        test("the future offset defaults to 24 hours and NONE has none") {
            IndexRetention.NONE.maxFutureOffset shouldBe null
            IndexRetention.NONE.isTooFarAhead(Long.MAX_VALUE, 0) shouldBe false
            IndexRetention.LTR_DEFAULT.maxFutureOffset shouldBe Duration.ofHours(24)
            IndexRetention.KARMA_DEFAULT.maxFutureOffset shouldBe Duration.ofHours(24)
            IndexRetention(null).maxFutureOffset shouldBe Duration.ofHours(24)
        }

        test("an invalid future offset is refused") {
            val age = Duration.ofDays(1)
            val skew = Duration.ofMinutes(5)
            shouldThrow<IllegalArgumentException> { IndexRetention(age, skew, Duration.ZERO) }
            shouldThrow<IllegalArgumentException> { IndexRetention(age, skew, Duration.ofSeconds(-1)) }
            shouldThrow<IllegalArgumentException> { IndexRetention(age, skew, Duration.ofMinutes(4)) }
            IndexRetention(age, skew, skew).maxFutureOffset shouldBe skew
        }

        test("an invalid configuration is refused") {
            shouldThrow<IllegalArgumentException> { IndexRetention(Duration.ZERO) }
            shouldThrow<IllegalArgumentException> { IndexRetention(Duration.ofSeconds(-1)) }
            shouldThrow<IllegalArgumentException> { IndexRetention(Duration.ofDays(1), Duration.ofSeconds(-1)) }
        }
    })
