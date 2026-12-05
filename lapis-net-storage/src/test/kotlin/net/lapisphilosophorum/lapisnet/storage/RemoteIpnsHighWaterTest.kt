package net.lapisphilosophorum.lapisnet.storage

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.string.shouldNotContain
import io.kotest.matchers.types.shouldBeInstanceOf
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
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

        fun fileStore(
            file: Path,
            identity: DualKeyIdentity,
        ) = EncryptedFileIpnsHighWaterStore(file, identity)

        fun newFile(): Path = Files.createTempDirectory("q18e-hw").resolve("onion").resolve(IPNS_HIGH_WATER_FILE)

        test("Q18-E restart: below the mark is rejected, equal is accepted, higher is persisted") {
            val file = newFile()
            val identity = DualKeyIdentity.generate()
            val id = IpnsIdentity.generate()
            RemoteIpnsHighWater(wallClock = { now }, store = fileStore(file, identity)).apply {
                offer(id.validated(sequence = 5))
                stopAndClear()
            }
            val second = RemoteIpnsHighWater(wallClock = { now }, store = fileStore(file, identity))
            second.minSequence(id.peerId) shouldBe 5L
            second.current(id.peerId).shouldBeNull()
            second.offerResult(id.validated(sequence = 3)) shouldBe RemoteIpnsHighWater.Offer.BelowPersistedMark
            second.current(id.peerId).shouldBeNull()
            second.offerResult(id.validated(sequence = 5)).shouldBeInstanceOf<RemoteIpnsHighWater.Offer.Accepted>()
            second.offerResult(id.validated(sequence = 6)).shouldBeInstanceOf<RemoteIpnsHighWater.Offer.Accepted>()
            // written at once, without stop
            RemoteIpnsHighWater(wallClock = { now }, store = fileStore(file, identity))
                .minSequence(id.peerId) shouldBe 6L
        }

        test("Q18-E: the persisted mark never decreases") {
            val file = newFile()
            val identity = DualKeyIdentity.generate()
            val id = IpnsIdentity.generate()
            val water = RemoteIpnsHighWater(wallClock = { now }, store = fileStore(file, identity))
            water.offer(id.validated(sequence = 6))
            water.offerResult(id.validated(sequence = 4)).shouldBeInstanceOf<RemoteIpnsHighWater.Offer.Held>()
            water.stopAndClear()
            RemoteIpnsHighWater(wallClock = { now }, store = fileStore(file, identity))
                .minSequence(id.peerId) shouldBe 6L
        }

        test("Q18-E: an expired mark is dropped at load and on access") {
            val file = newFile()
            val identity = DualKeyIdentity.generate()
            val id = IpnsIdentity.generate()
            var clock = now
            val first = RemoteIpnsHighWater(wallClock = { clock }, store = fileStore(file, identity))
            first.offer(id.validated(sequence = 5, notValidAfter = now.plus(Duration.ofMinutes(10))))
            val loaded = RemoteIpnsHighWater(wallClock = { clock }, store = fileStore(file, identity))
            loaded.minSequence(id.peerId) shouldBe 5L
            clock = now.plus(Duration.ofMinutes(11))
            loaded.minSequence(id.peerId) shouldBe -1L
            loaded.sizeForTest() shouldBe 0
            RemoteIpnsHighWater(wallClock = { clock }, store = fileStore(file, identity)).sizeForTest() shouldBe 0
        }

        test("Q18-E: capacity holds across a restart, the least recently used publisher is gone") {
            val file = newFile()
            val identity = DualKeyIdentity.generate()
            val ids = List(257) { IpnsIdentity.generate() }
            val first = RemoteIpnsHighWater(wallClock = { now }, store = fileStore(file, identity))
            ids.forEach { first.offer(it.validated(sequence = 1)) }
            first.stopAndClear()
            val second = RemoteIpnsHighWater(wallClock = { now }, store = fileStore(file, identity))
            second.sizeForTest() shouldBe 256
            second.minSequence(ids.first().peerId) shouldBe -1L
            second.minSequence(ids[1].peerId) shouldBe 1L
            second.minSequence(ids.last().peerId) shouldBe 1L
        }

        test("Q18-E: clear keeps the file, stopAndClear closes the store and later offers are refused") {
            val file = newFile()
            val identity = DualKeyIdentity.generate()
            val id = IpnsIdentity.generate()
            val water = RemoteIpnsHighWater(wallClock = { now }, store = fileStore(file, identity))
            water.offer(id.validated(sequence = 2))
            val bytes = Files.readAllBytes(file)
            water.clear()
            Files.readAllBytes(file).contentEquals(bytes) shouldBe true
            water.stopAndClear()
            water.stopAndClear()
            water.offerResult(id.validated(sequence = 3)) shouldBe RemoteIpnsHighWater.Offer.Closed
            water.minSequence(id.peerId) shouldBe -1L
            Files.readAllBytes(file).contentEquals(bytes) shouldBe true
        }

        test("Q18-E: a failing save does not reach the caller, the protection stays and the write is retried") {
            var failing = true
            val saved = ArrayList<List<IpnsMark>>()
            var closedStore = false
            val backing = fileStore(newFile(), DualKeyIdentity.generate())
            val store =
                object : IpnsHighWaterStore by backing {
                    override fun load(): IpnsHighWaterLoad = IpnsHighWaterLoad.Missing

                    override fun save(marks: List<IpnsMark>) {
                        if (failing) throw IOException("nope")
                        saved += marks
                    }

                    override fun close() {
                        closedStore = true
                    }
                }
            val id = IpnsIdentity.generate()
            val water = RemoteIpnsHighWater(wallClock = { now }, store = store)
            water.offerResult(id.validated(sequence = 4)).shouldBeInstanceOf<RemoteIpnsHighWater.Offer.Accepted>()
            water.minSequence(id.peerId) shouldBe 4L
            failing = false
            water.stopAndClear()
            saved.single().single().sequence shouldBe 4L
            closedStore shouldBe true
        }
    })
