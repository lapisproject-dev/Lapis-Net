package net.lapisphilosophorum.lapisnet.storage

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.string.shouldNotContain
import java.time.Duration
import java.time.Instant

/** Wave Q18: the in-memory high-water mark of IPNS records seen through a remote source. */
class RemoteIpnsHighWaterTest :
    FunSpec({
        val now = Instant.now()

        fun hw(
            capacity: Int = 256,
            clock: () -> Instant = { now },
        ) = RemoteIpnsHighWater(capacity, clock)

        test("a newer record replaces an older one, an older one does not replace a newer one") {
            val id = IpnsIdentity.generate()
            val water = hw()
            val one = id.validated(sequence = 1)
            val two = id.validated(sequence = 2)
            water.offer(one) shouldBe one
            water.offer(two) shouldBe two
            water.offer(one) shouldBe two
            water.current(id.peerId)?.sequence shouldBe 2L
        }

        test("the same sequence with a later expiry wins") {
            val id = IpnsIdentity.generate()
            val water = hw()
            val early = id.validated(sequence = 5, notValidAfter = now.plus(Duration.ofHours(1)))
            val late = id.validated(sequence = 5, notValidAfter = now.plus(Duration.ofHours(2)))
            water.offer(early)
            water.offer(late) shouldBe late
            water.offer(early) shouldBe late
        }

        test("an expired entry is removed on access") {
            val id = IpnsIdentity.generate()
            var clock = now
            val water = hw(clock = { clock })
            water.offer(id.validated(sequence = 1, notValidAfter = now.plus(Duration.ofMinutes(10))))
            water.current(id.peerId) shouldNotBe null
            clock = now.plus(Duration.ofMinutes(11))
            water.current(id.peerId).shouldBeNull()
            water.sizeForTest() shouldBe 0
        }

        test("capacity is bounded, the least recently used publisher is dropped") {
            val water = hw(capacity = 256)
            val ids = List(257) { IpnsIdentity.generate() }
            ids.forEach { water.offer(it.validated(sequence = 1)) }
            water.sizeForTest() shouldBe 256
            water.current(ids.first().peerId).shouldBeNull()
            water.current(ids.last().peerId) shouldNotBe null
        }

        test("clear empties it, and the output names no publisher") {
            val id = IpnsIdentity.generate()
            val water = hw()
            water.offer(id.validated(sequence = 1))
            water.toString() shouldNotContain id.peerId.toBase58()
            water.clear()
            water.sizeForTest() shouldBe 0
            water.current(id.peerId).shouldBeNull()
        }
    })
