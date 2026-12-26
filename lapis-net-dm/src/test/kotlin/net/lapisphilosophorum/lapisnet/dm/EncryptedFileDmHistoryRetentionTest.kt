package net.lapisphilosophorum.lapisnet.dm

import ch.qos.logback.classic.Logger
import ch.qos.logback.classic.spi.ILoggingEvent
import ch.qos.logback.core.read.ListAppender
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.ints.shouldBeGreaterThan
import io.kotest.matchers.ints.shouldBeLessThanOrEqual
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.string.shouldNotContain
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.slf4j.LoggerFactory
import java.io.IOException
import java.nio.file.FileSystems
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import java.time.Duration
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import kotlin.concurrent.thread
import kotlin.io.path.exists
import kotlin.io.path.listDirectoryEntries
import kotlin.io.path.name

private val posix = "posix" in FileSystems.getDefault().supportedFileAttributeViews()

/** The first moment at which December 2026 may be deleted with 90 days: 2027-01-01 plus 90 days. */
private val DECEMBER_GOES = at("2027-04-01", "00:00:00")

private fun keysOf(session: RetentionSession) =
    (
        DmHistoryKeyFile(
            session.directory,
            identityOf.getValue(session.directory.toString()),
            java.security.SecureRandom(),
        )
    ).use { (it.load() as KeyFileLoad.Loaded).state }

private val identityOf = java.util.concurrent.ConcurrentHashMap<String, DualKeyIdentity>()

private class Setup(
    val directory: java.nio.file.Path = newHistoryDirectory(),
    val identity: DualKeyIdentity = DualKeyIdentity.generate(),
    start: String = "2026-12-15",
) {
    val clock = TestClock(at(start))
    val peer = historyPeer()

    init {
        identityOf[directory.toString()] = identity
    }

    fun open(
        retention: DmHistoryRetention = DmHistoryRetention.DEFAULT,
        anchor: DmHistoryTimeAnchor? = null,
    ) = openRetention(directory, identity, clock, retention, anchor)

    /** One message in December 2026 and one in January 2027, both written. */
    fun twoMonths(session: RetentionSession) {
        session.say(peer, "december")
        session.flush()
        session.passTo(at("2027-01-10"))
        session.say(peer, "january")
        session.flush()
    }
}

class EncryptedFileDmHistoryRetentionTest :
    FunSpec({
        test("a new month gets a new key, saved before the data that needs it") {
            val setup = Setup()
            val session = setup.open()
            session.say(setup.peer, "december")
            session.flush()
            keysOf(session).live.size shouldBe 1
            session.passTo(at("2027-01-10"))

            val file = session.fileOf(setup.peer)
            val events = ArrayList<String>()
            session.history.keySaveHook = { saved ->
                if (saved) events.add("keys saved, ${segmentCount(file)} segment(s) on disk")
            }
            session.history.writeHook = { events.add("write") }
            session.say(setup.peer, "january")
            session.flush()

            events shouldBe listOf("keys saved, 1 segment(s) on disk", "write")
            keysOf(session).live.size shouldBe 2
            segmentCount(file) shouldBe 2
            session.close()
        }

        test("without a saved key no data is written, and the retry succeeds") {
            val setup = Setup()
            val session = setup.open()
            session.history.keySaveHook = { saved -> if (!saved) throw IOException("disk full") }
            session.say(setup.peer, "hello")
            session.flush()
            session.fileOf(setup.peer).exists() shouldBe false
            session.history.writeFailures.get() shouldBe 1

            session.history.keySaveHook = null
            session.flush()
            session.fileOf(setup.peer).exists() shouldBe true
            session.close()
            val again = setup.open()
            again.bodies(setup.peer) shouldBe listOf("hello")
            again.close()
        }

        test("a month is deleted 90 days after its end, not a second earlier, whatever the age of the entry") {
            val setup = Setup(start = "2026-12-01")
            val session = setup.open()
            session.say(setup.peer, "first of december")
            session.passTo(at("2026-12-31", "23:00:00"))
            session.say(setup.peer, "last of december")
            session.passTo(at("2027-01-10"))
            session.say(setup.peer, "january")
            session.flush()

            session.passTo(DECEMBER_GOES - 1)
            session.bodies(setup.peer) shouldBe listOf("first of december", "last of december", "january")
            session.status.nextDeletionMonth shouldBe "2026-12"
            session.status.nextDeletionDate shouldBe "2027-04-01"

            session.clock.pass(1)
            session.tick()
            session.bodies(setup.peer) shouldBe listOf("january")
            segmentCount(session.fileOf(setup.peer)) shouldBe 1
            keysOf(session).destroyedThrough shouldBe 2026 * 12 + 11
            keysOf(session).destroyed.keys.toList() shouldBe listOf(2026 * 12 + 11)
            session.status.nextDeletionMonth shouldBe "2027-01"
            session.close()

            val again = setup.open()
            again.bodies(setup.peer) shouldBe listOf("january")
            again.close()
        }

        test("a conversation with only expired entries loses its file") {
            val setup = Setup()
            val session = setup.open()
            session.say(setup.peer, "december")
            session.flush()
            val file = session.fileOf(setup.peer)
            session.passTo(DECEMBER_GOES)
            session.store.peers() shouldBe emptyList()
            file.exists() shouldBe false
            session.close()
        }

        test("never deletes nothing and keeps one key per month") {
            val setup = Setup()
            val session = setup.open(DmHistoryRetention.Never)
            for (month in 1..12) {
                session.say(setup.peer, "m$month")
                session.flush()
                session.passDays(31)
            }
            session.passDays(3650)
            session.bodies(setup.peer).size shouldBe 12
            keysOf(session).live.size shouldBe 12
            keysOf(session).destroyed.size shouldBe 0
            session.status.state shouldBe DmHistoryRetentionState.NEVER
            session.status.retentionDays shouldBe null
            session.status.nextDeletionMonth shouldBe null
            session.close()
        }

        for (before in listOf(DmHistoryRetention.Days(90), DmHistoryRetention.Never)) {
            test("shortening from $before applies after seven days") {
                val setup = Setup()
                val session = setup.open(before)
                session.say(setup.peer, "december")
                session.flush()
                session.passTo(at("2027-02-15"))
                session.close()

                val shorter = setup.open(DmHistoryRetention.Days(30))
                shorter.status.state shouldBe DmHistoryRetentionState.DEFERRED_CHANGE
                shorter.status.deferredUntilDate shouldBe "2027-02-22"
                shorter.status.nextDeletionDate shouldBe "2027-02-22"
                shorter.passDays(6)
                shorter.bodies(setup.peer) shouldBe listOf("december")
                shorter.close()

                // a restart does not start the seven days again
                val again = setup.open(DmHistoryRetention.Days(30))
                again.status.deferredUntilDate shouldBe "2027-02-22"
                again.passDays(1)
                again.bodies(setup.peer) shouldBe emptyList()
                again.status.state shouldBe DmHistoryRetentionState.ACTIVE
                again.close()
            }
        }

        test("a longer retention applies at once, and ends a pending shorter one") {
            val setup = Setup()
            val session = setup.open()
            session.say(setup.peer, "december")
            session.flush()
            session.close()
            val shorter = setup.open(DmHistoryRetention.Days(30))
            shorter.status.state shouldBe DmHistoryRetentionState.DEFERRED_CHANGE
            shorter.close()
            val longer = setup.open(DmHistoryRetention.Days(200))
            longer.status.state shouldBe DmHistoryRetentionState.ACTIVE
            longer.status.nextDeletionDate shouldBe "2027-07-20"
            longer.passTo(at("2027-07-19"))
            longer.bodies(setup.peer) shouldBe listOf("december")
            longer.close()
        }

        test("a jump of 40 days pauses until the node has run for 72 hours") {
            val setup = Setup()
            val session = setup.open(DmHistoryRetention.Days(30))
            session.say(setup.peer, "december")
            session.flush()
            session.passTo(at("2027-01-10"))
            session.clock.jump(40 * DAY)
            session.tick()

            session.status.state shouldBe DmHistoryRetentionState.PAUSED_CLOCK
            session.status.pauseReason shouldBe "clock-ahead"
            session.status.clockAheadDays shouldBe 40
            session.say(setup.peer, "during the pause")
            session.flush()
            // written into the month of the high-water mark, not into the month the clock claims
            keysOf(session).live.keys.toList() shouldBe listOf(2026 * 12 + 11, 2027 * 12)

            repeat(11) {
                session.clock.pass(6 * 3600)
                session.tick()
            }
            session.status.pausedSinceUptimeHours shouldBe 66
            session.bodies(setup.peer) shouldBe listOf("december", "during the pause")
            session.clock.pass(6 * 3600)
            session.tick()
            session.status.state shouldBe DmHistoryRetentionState.ACTIVE
            session.bodies(setup.peer) shouldBe listOf("during the pause")
            session.close()
        }

        test("repeated jumps below the threshold add up and pause instead of deleting") {
            val setup = Setup(start = "2026-12-26")
            val session = setup.open(DmHistoryRetention.Days(30))
            session.say(setup.peer, "today")
            session.flush()
            repeat(12) {
                session.clock.pass(3600)
                session.clock.jump(31 * DAY)
                session.tick()
                session.bodies(setup.peer) shouldBe listOf("today")
            }
            session.status.pauseReason shouldBe "clock-ahead"
            session.close()
        }

        test("jumps between two runs cannot walk the high-water mark ahead") {
            val setup = Setup(start = "2026-12-26")
            val session = setup.open(DmHistoryRetention.Days(30))
            session.say(setup.peer, "today")
            repeat(6) {
                session.clock.jump(31 * DAY)
                session.say(setup.peer, "later $it")
            }
            session.tick()
            session.status.pauseReason shouldBe "clock-ahead"
            session.bodies(setup.peer).first() shouldBe "today"
            session.close()
        }

        test("a clock set back after a pause by jumps does not buy another step") {
            val setup = Setup(start = "2026-12-26")
            val session = setup.open(DmHistoryRetention.Days(30))
            session.say(setup.peer, "today")
            repeat(8) {
                session.clock.jump(31 * DAY)
                session.tick()
                session.clock.jump(-2 * 3600)
                session.tick()
            }
            session.status.pauseReason shouldBe "clock-ahead"
            session.bodies(setup.peer) shouldBe listOf("today")
            session.close()
        }

        test("jumps during a pause restart the count, so the pause cannot end on a walked-ahead clock") {
            val setup = Setup(start = "2026-12-26")
            val session = setup.open(DmHistoryRetention.Days(30))
            session.say(setup.peer, "today")
            session.clock.jump(40 * DAY)
            session.tick()
            repeat(100) {
                session.clock.pass(3600)
                session.clock.jump(31 * DAY)
                session.tick()
            }
            session.status.pauseReason shouldBe "clock-ahead"
            session.bodies(setup.peer) shouldBe listOf("today")
            session.close()
        }

        test("one suspend below the threshold does not pause") {
            val setup = Setup()
            val session = setup.open()
            session.clock.jump(20 * DAY)
            session.tick()
            session.passDays(100)
            session.status.pauseReason shouldBe null
            session.close()
        }

        test("acknowledging does not wait for a busy writer") {
            val setup = Setup()
            val session = setup.open()
            val release = CountDownLatch(1)
            val busy = CountDownLatch(1)
            session.history.writeHook = {
                busy.countDown()
                release.await()
            }
            session.say(setup.peer, "slow")
            val writer = thread { session.flush() }
            busy.await(30, TimeUnit.SECONDS) shouldBe true
            shouldThrow<TimeoutException> { session.history.acknowledgeNotice(Duration.ofMillis(100)) }
            release.countDown()
            writer.join()
            session.close()
        }

        test("run time adds up across restarts, time switched off does not, and a new jump starts over") {
            val setup = Setup()
            val session = setup.open()
            session.say(setup.peer, "december")
            session.flush()
            session.clock.jump(40 * DAY)
            session.tick()
            repeat(6) {
                session.clock.pass(6 * 3600)
                session.tick()
            }
            session.status.pausedSinceUptimeHours shouldBe 36
            session.close()

            setup.clock.pass(20 * DAY)
            val again = setup.open()
            again.status.state shouldBe DmHistoryRetentionState.PAUSED_CLOCK
            again.status.pausedSinceUptimeHours shouldBe 36

            again.clock.jump(40 * DAY)
            again.tick()
            again.status.pausedSinceUptimeHours shouldBe 0
            again.clock.pass(6 * 3600)
            again.tick()
            again.clock.jump(-2 * DAY)
            again.tick()
            again.status.pausedSinceUptimeHours shouldBe 0
            repeat(12) {
                again.clock.pass(6 * 3600)
                again.tick()
            }
            again.status.state shouldBe DmHistoryRetentionState.ACTIVE
            again.close()
        }

        test("sessions shorter than the run interval add up to the end of a pause") {
            val setup = Setup()
            val first = setup.open()
            first.say(setup.peer, "december")
            first.flush()
            first.clock.jump(40 * DAY)
            first.tick()
            first.clock.pass(4 * 3600)
            first.close()
            repeat(17) { i ->
                setup.clock.pass(20 * 3600)
                val short = setup.open()
                short.status.state shouldBe DmHistoryRetentionState.PAUSED_CLOCK
                short.status.pausedSinceUptimeHours shouldBe 4 * (i + 1)
                // no run but the one at start: only the stop counts these hours
                short.clock.pass(4 * 3600)
                short.close()
            }

            val last = setup.open()
            last.status.state shouldBe DmHistoryRetentionState.ACTIVE
            last.close()
        }

        test("a suspend during a pause neither counts nor restarts the count") {
            val setup = Setup()
            val session = setup.open()
            session.say(setup.peer, "december")
            session.flush()
            session.clock.jump(40 * DAY)
            session.tick()
            repeat(11) {
                session.clock.pass(3 * 3600)
                // the lid is closed: only the wall clock moves
                session.clock.jump(21 * 3600)
                session.clock.pass(3 * 3600)
                session.tick()
            }
            session.status.pausedSinceUptimeHours shouldBe 66
            session.clock.jump(10 * DAY)
            session.clock.pass(6 * 3600)
            session.tick()
            session.status.state shouldBe DmHistoryRetentionState.ACTIVE
            session.close()
        }

        test("a disagreeing chain time keeps the pause, an unavailable one does not") {
            val setup = Setup()
            var chain: () -> Long = { error("offline") }
            val session = setup.open(anchor = { chain() })
            session.say(setup.peer, "december")
            session.flush()
            session.clock.jump(40 * DAY)
            session.tick()
            chain = { setup.clock.wall - 40 * DAY }
            repeat(20) {
                session.clock.pass(6 * 3600)
                session.history.retentionCycleNow()
            }
            session.status.state shouldBe DmHistoryRetentionState.PAUSED_CLOCK
            session.status.pauseReason shouldBe "anchor-mismatch"
            session.status.clockAheadDays shouldBe 40

            chain = { error("offline") }
            session.clock.pass(6 * 3600)
            session.history.retentionCycleNow()
            session.status.state shouldBe DmHistoryRetentionState.ACTIVE
            session.close()
        }

        test("a chain time alone never deletes anything") {
            val setup = Setup()
            val session = setup.open()
            session.say(setup.peer, "december")
            session.flush()
            session.tick(at("2035-01-01"))
            session.bodies(setup.peer) shouldBe listOf("december")
            session.close()
        }

        test("a clock before the floor deletes nothing and says so") {
            val setup = Setup()
            val session = setup.open(DmHistoryRetention.Days(30))
            session.say(setup.peer, "december")
            session.flush()
            session.close()
            setup.clock.wall = at("1970-01-02")
            val again = setup.open(DmHistoryRetention.Days(30))
            again.status.state shouldBe DmHistoryRetentionState.PAUSED_CLOCK
            again.status.pauseReason shouldBe "clock-implausible"
            again.status.nextDeletionDate shouldBe null
            again.bodies(setup.peer) shouldBe listOf("december")
            again.close()
        }

        test("a clock set back keeps everything readable and never brings back a destroyed month") {
            val setup = Setup()
            val session = setup.open()
            setup.twoMonths(session)
            session.passTo(DECEMBER_GOES)
            session.clock.jump(-200 * DAY)
            session.tick()
            session.bodies(setup.peer) shouldBe listOf("january")
            session.say(setup.peer, "after")
            session.flush()
            val keys = keysOf(session)
            keys.destroyedThrough shouldBe 2026 * 12 + 11
            keys.live.keys.toList() shouldBe listOf(2027 * 12, 2027 * 12 + 3)
            session.close()
            val again = setup.open()
            again.bodies(setup.peer) shouldBe listOf("january", "after")
            again.close()
        }

        for (step in EncryptedFileDmHistoryStore.ExpiryStep.entries) {
            test("a stop $step of an expiry loses nothing that is not due and finishes the next time") {
                val setup = Setup()
                val session = setup.open()
                setup.twoMonths(session)
                session.passTo(DECEMBER_GOES - 1)
                session.history.expiryHook = { if (it == step) error("killed") }
                session.clock.pass(1)
                runCatching { session.tick() }.isFailure shouldBe true
                session.history.abandon()

                val keys = keysOf(session)
                (2026 * 12 + 11 in keys.live) shouldBe (step != EncryptedFileDmHistoryStore.ExpiryStep.AFTER_KEYS)
                (2027 * 12 in keys.live) shouldBe true
                val again = setup.open()
                again.bodies(setup.peer) shouldBe listOf("january")
                (2026 * 12 + 11 in keysOf(again).live) shouldBe false
                segmentCount(again.fileOf(setup.peer)) shouldBe 1
                again.close()
            }
        }

        test("a stop between saving a key and writing the data is harmless") {
            val setup = Setup()
            val session = setup.open()
            session.say(setup.peer, "december")
            session.flush()
            session.passTo(at("2027-01-10"))
            session.history.writeHook = { error("killed") }
            session.say(setup.peer, "january")
            session.flush()
            session.history.abandon()
            val again = setup.open()
            again.bodies(setup.peer) shouldBe listOf("december")
            again.say(setup.peer, "again")
            again.close()
            val last = setup.open()
            last.bodies(setup.peer) shouldBe listOf("december", "again")
            last.close()
        }

        test("a file whose months are all destroyed is deleted by the first run") {
            val setup = Setup()
            val session = setup.open()
            session.say(setup.peer, "december")
            session.flush()
            val file = session.fileOf(setup.peer)
            val old = Files.readAllBytes(file)
            session.passTo(DECEMBER_GOES)
            session.close()
            Files.write(file, old)

            val again = setup.open()
            again.store.peers() shouldBe emptyList()
            file.exists() shouldBe false
            again.close()
        }

        val broken =
            listOf(
                Triple("damaged", DmHistoryRetentionState.KEYS_UNREADABLE) { keys: java.nio.file.Path ->
                    val bytes = Files.readAllBytes(keys)
                    bytes[bytes.size - 1] = (bytes[bytes.size - 1].toInt() xor 1).toByte()
                    Files.write(keys, bytes)
                    Unit
                },
                Triple("missing", DmHistoryRetentionState.KEYS_MISSING) { keys: java.nio.file.Path ->
                    Files.delete(keys)
                },
                Triple("of a newer format", DmHistoryRetentionState.KEYS_NEWER_FORMAT) { keys: java.nio.file.Path ->
                    val bytes = Files.readAllBytes(keys)
                    bytes[4] = 2
                    Files.write(keys, bytes)
                    Unit
                },
                Triple("a directory", DmHistoryRetentionState.KEYS_UNREADABLE) { keys: java.nio.file.Path ->
                    Files.delete(keys)
                    Files.createDirectory(keys)
                    Unit
                },
                Triple("not readable", DmHistoryRetentionState.KEYS_UNREADABLE) { keys: java.nio.file.Path ->
                    Files.setPosixFilePermissions(keys, PosixFilePermissions.fromString("---------"))
                    Unit
                },
            )
        for ((label, state, damage) in broken) {
            test("with a keys.bin that is $label no history file is deleted, changed or renamed") {
                assumeTrue(posix)
                val setup = Setup()
                val session = setup.open()
                setup.twoMonths(session)
                session.close()
                val keys = setup.directory.resolve("keys.bin")
                damage(keys)
                val before =
                    setup.directory.listDirectoryEntries("*.dmh*").associate {
                        it.name to
                            Files.readAllBytes(it).toList()
                    }

                setup.clock.pass(400 * DAY)
                val again = setup.open(DmHistoryRetention.Days(30))
                again.status.state shouldBe state
                again.status.showNotice shouldBe false
                again.say(setup.peer, "memory only")
                again.flush()
                again.tick()
                again.history.acknowledgeNotice().state shouldBe state
                again.close()

                setup.directory.listDirectoryEntries("*.dmh*").associate {
                    it.name to Files.readAllBytes(it).toList()
                } shouldBe before
                if (label == "missing") keys.exists() shouldBe false
            }
        }

        test("damaged key files set aside are bounded") {
            val setup = Setup()
            setup.open().apply { say(setup.peer, "x") }.close()
            repeat(10) {
                Files.write(setup.directory.resolve("keys.bin"), "LNDK\u0001broken".toByteArray())
                setup.open().close()
            }
            setup.directory.listDirectoryEntries("keys.bin.unreadable*").size shouldBeLessThanOrEqual 8
        }

        test("a segment of an unknown key leaves the file alone and keeps the rest readable") {
            val setup = Setup()
            val session = setup.open()
            session.say(setup.peer, "december")
            session.flush()
            val keys = setup.directory.resolve("keys.bin")
            val olderKeys = Files.readAllBytes(keys)
            session.passTo(at("2027-01-10"))
            session.say(setup.peer, "january")
            session.close()
            Files.write(keys, olderKeys)

            val again = setup.open()
            again.bodies(setup.peer) shouldBe listOf("december")
            val file = again.fileOf(setup.peer)
            val before = Files.readAllBytes(file).toList()
            again.say(setup.peer, "memory only")
            again.passTo(DECEMBER_GOES + 60 * DAY)
            again.close()
            Files.readAllBytes(file).toList() shouldBe before
        }

        test("a removed or swapped segment makes the file invalid") {
            val setup = Setup()
            val session = setup.open()
            setup.twoMonths(session)
            val tag = session.history.tagFor(setup.peer)
            val file = session.fileOf(setup.peer)
            session.close()
            val original = Files.readAllBytes(file)
            val owner =
                java.security.MessageDigest
                    .getInstance(
                        "SHA-256",
                    ).digest(setup.identity.secp256k1KeyPair.publicKey.bytes)
            val segments = DmHistoryV2Codec.decode(original, tag, owner, 500)

            fun rebuild(order: List<Int>) =
                DmHistoryV2Codec.encode(
                    tag,
                    owner,
                    order.map { DmHistoryV2Codec.SealInput(segments[it].keyId, ByteArray(0)) },
                ) { i, _, _ -> segments[order[i]].sealed }

            rebuild(listOf(0, 1)).toList() shouldBe original.toList()
            for (order in listOf(listOf(0), listOf(1), listOf(1, 0))) {
                Files.write(file, rebuild(order))
                val again = setup.open()
                again.bodies(setup.peer) shouldBe emptyList()
                file.exists() shouldBe false
                again.close()
                setup.directory.listDirectoryEntries("*.unreadable*").forEach { Files.delete(it) }
            }
        }

        test("a fresh history has no notice and writes no key file before there is something to keep") {
            val setup = Setup()
            val session = setup.open()
            session.status.showNotice shouldBe false
            session.status.state shouldBe DmHistoryRetentionState.ACTIVE
            session.tick()
            setup.directory.exists() shouldBe false
            session.close()
        }

        test("nothing about keys, key ids, tags or peers is logged") {
            val setup = Setup()
            val appender = ListAppender<ILoggingEvent>().also { it.start() }
            val logger = LoggerFactory.getLogger("net.lapisphilosophorum.lapisnet.dm") as Logger
            logger.addAppender(appender)
            try {
                val session = setup.open()
                setup.twoMonths(session)
                val keys = keysOf(session)
                val secrets =
                    keys.live.values.flatMap { listOf(it.key, it.keyId) } + session.history.tagFor(setup.peer)
                session.passTo(DECEMBER_GOES)
                session.close()
                val file = setup.directory.resolve("keys.bin")
                Files.write(file, byteArrayOf(1))
                setup.open().close()

                appender.list.size shouldBeGreaterThan 0
                val forbidden =
                    secrets.map { bytes -> bytes.joinToString("") { "%02x".format(it) } } +
                        listOf(setup.peer.fingerprint(), setup.directory.toString(), "december")
                for (event in appender.list) {
                    val text = event.formattedMessage + (event.throwableProxy?.message ?: "")
                    forbidden.forEach { text shouldNotContain it }
                }
                keys.live.size shouldNotBe 0
            } finally {
                logger.detachAppender(appender)
            }
        }
    })
