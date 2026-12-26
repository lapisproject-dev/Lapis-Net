package net.lapisphilosophorum.lapisnet.storage.integrity

import ch.qos.logback.classic.Logger
import ch.qos.logback.classic.spi.ILoggingEvent
import ch.qos.logback.core.read.ListAppender
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.longs.shouldBeLessThan
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldNotContain
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import org.slf4j.LoggerFactory
import java.nio.file.Files
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

private const val CONTACTS = "dm-accepted-contacts/contacts.bin"
private const val MAIL = "mail-inbox/aaaa.lmi"
private const val VERITAS = "veritas-grants.manifest"

class RollbackWatermarkServiceTest :
    FunSpec({
        val identity = DualKeyIdentity.generate()

        test("an old data directory without a watermark starts a silent baseline, then restarts stay quiet") {
            val directory = newDirectory()
            write(directory, CONTACTS, "one")
            val first = run(directory, identity)
            first.state shouldBe IntegrityState.BASELINE_NEW
            first.previousStop shouldBe PreviousStop.UNKNOWN
            val second = run(directory, identity)
            second.state shouldBe IntegrityState.OK
            second.previousStop shouldBe PreviousStop.CLEAN
        }

        test("a file replaced by an earlier copy, a removed file and a returned file are findings") {
            val directory = newDirectory()
            val contacts = write(directory, CONTACTS, "one")
            val mail = write(directory, MAIL, "mail")
            write(directory, VERITAS, "v1")
            run(directory, identity)
            // the node itself changes and deletes (seen by its final checkpoint)
            run(directory, identity) {
                Files.writeString(contacts, "two")
                Files.delete(mail)
            }
            Files.writeString(contacts, "one")
            write(directory, MAIL, "mail")
            Files.delete(directory.resolve(VERITAS))

            val status = run(directory, identity)

            status.state shouldBe IntegrityState.FINDING
            status.older shouldBe 1
            status.reappeared shouldBe 1
            status.missing shouldBe 1
            status.categories shouldBe listOf("contacts", "mail-inbox", "veritas-index")
            // nothing was touched
            Files.readString(contacts) shouldBe "one"
            Files.exists(mail) shouldBe true
        }

        test("acknowledging clears the findings for good and leaves the data alone") {
            val directory = newDirectory()
            val contacts = write(directory, CONTACTS, "one")
            run(directory, identity)
            Files.delete(contacts)
            var after: StorageIntegrityStatus? = null
            run(directory, identity) { after = it.acknowledge() }
            checkNotNull(after).state shouldBe IntegrityState.OK
            checkNotNull(after).missing shouldBe 0
            val next = run(directory, identity)
            next.state shouldBe IntegrityState.OK
            next.missing shouldBe 0
            Files.exists(contacts) shouldBe false
        }

        test("an address book that appears, changes and becomes an empty list raises nothing over several runs") {
            val directory = newDirectory()
            run(directory, identity).state shouldBe IntegrityState.BASELINE_NEW
            val book = directory.resolve("address-book/address-book.bin")
            run(directory, identity) { write(directory, "address-book/address-book.bin", "one") }
            run(directory, identity) { Files.writeString(book, "two") }
            run(directory, identity) { Files.writeString(book, "empty list, new nonce") }
            val status = run(directory, identity)
            status.state shouldBe IntegrityState.OK
            status.missing + status.older + status.reappeared + status.uncertain shouldBe 0
        }

        test("an old copy of the block list is reported as older, its ordinary life is no finding") {
            val directory = newDirectory()
            run(directory, identity)
            val list = directory.resolve("block-list/block-list.bin")
            run(directory, identity) { write(directory, "block-list/block-list.bin", "one") }
            run(directory, identity) { Files.writeString(list, "two") }
            // emptied, then written again after a reset: always new bytes
            run(directory, identity) { Files.writeString(list, "empty list, new nonce") }
            run(directory, identity) {
                Files.move(list, list.resolveSibling("block-list.bin.unreadable"))
                it.checkpoint()
            }
            run(directory, identity).state shouldBe IntegrityState.OK
            run(directory, identity) { write(directory, "block-list/block-list.bin", "after reset") }
            val clean = run(directory, identity)
            clean.state shouldBe IntegrityState.OK
            clean.missing + clean.older + clean.reappeared + clean.uncertain shouldBe 0

            Files.writeString(list, "two")
            val status = run(directory, identity)
            status.state shouldBe IntegrityState.FINDING
            status.older shouldBe 1
            status.categories shouldBe listOf("block-list")
        }

        test("an unacknowledged finding survives a restart") {
            val directory = newDirectory()
            val contacts = write(directory, CONTACTS, "one")
            run(directory, identity)
            Files.delete(contacts)
            run(directory, identity).missing shouldBe 1
            run(directory, identity).missing shouldBe 1
        }

        test("after a crash an unwritten change is unknown and a deletion uncertain") {
            val directory = newDirectory()
            val contacts = write(directory, CONTACTS, "one")
            val mail = write(directory, MAIL, "mail")
            val crashed = service(directory, identity)
            crashed.checkBeforeOpen()
            Files.writeString(contacts, "two")
            Files.delete(mail)

            val status = run(directory, identity)

            status.state shouldBe IntegrityState.OK
            status.previousStop shouldBe PreviousStop.UNCLEAN
            status.unknown shouldBe 1
            status.uncertain shouldBe 1
        }

        test("what the node deletes or moves aside while running is no finding") {
            val directory = newDirectory()
            val mail = write(directory, MAIL, "mail")
            val contacts = write(directory, CONTACTS, "one")
            run(directory, identity) {
                Files.delete(mail)
                Files.move(contacts, contacts.resolveSibling("contacts.bin.unreadable"))
                it.checkpoint()
            }
            run(directory, identity).state shouldBe IntegrityState.OK
        }

        test("without an anchor there is no query; blocked by anonymity is reported as such") {
            val directory = newDirectory()
            run(directory, identity) {
                it.attachTipSource(null)
                it.start()
                it.status().anchor shouldBe AnchorState.NONE
            }
            run(directory, identity) {
                it.attachTipSource(null, AnchorState.BLOCKED_BY_ANONYMITY)
                it.start()
                it.refreshTip()
                it.status().anchor shouldBe AnchorState.BLOCKED_BY_ANONYMITY
                it.status().currentHeight shouldBe null
            }
        }

        test("time offline is information only: the age in blocks, long offline, no finding") {
            val directory = newDirectory()
            write(directory, CONTACTS, "one")
            run(directory, identity) {
                it.attachTipSource(ChainTipSource { 800_000 })
                it.refreshTip()
                it.status().ageBlocks shouldBe null
            }
            run(directory, identity) {
                it.attachTipSource(ChainTipSource { 810_000 })
                it.refreshTip()
                val status = it.status()
                status.anchor shouldBe AnchorState.AVAILABLE
                status.confirmedHeight shouldBe 800_000
                status.currentHeight shouldBe 810_000
                status.ageBlocks shouldBe 10_000
                status.longOffline shouldBe true
                status.state shouldBe IntegrityState.OK
                // a checkpoint does not move the age of this start
                it.checkpoint()
                it.status().ageBlocks shouldBe 10_000
            }
        }

        test("a falling server height is ignored and the maximum kept; a throwing source is 'failed'") {
            val directory = newDirectory()
            run(directory, identity) {
                it.attachTipSource(ChainTipSource { 900_000 })
                it.refreshTip()
            }
            run(directory, identity) {
                it.attachTipSource(ChainTipSource { 100 })
                it.refreshTip()
                it.status().anchor shouldBe AnchorState.FAILED
                it.status().currentHeight shouldBe null
            }
            run(directory, identity) {
                it.attachTipSource(ChainTipSource { error("down") })
                it.refreshTip()
                it.status().anchor shouldBe AnchorState.FAILED
            }
            run(directory, identity) {
                it.attachTipSource(ChainTipSource { 900_010 })
                it.refreshTip()
                it.status().confirmedHeight shouldBe 900_000
                it.status().ageBlocks shouldBe 10
            }
        }

        test("a hanging tip source blocks neither start nor stop") {
            val directory = newDirectory()
            val release = CountDownLatch(1)
            val entered = CountDownLatch(1)
            val started = System.nanoTime()
            val service = service(directory, identity)
            service.checkBeforeOpen()
            service.attachTipSource(
                ChainTipSource {
                    entered.countDown()
                    release.await(60, TimeUnit.SECONDS)
                    1
                },
            )
            service.start()
            entered.await(30, TimeUnit.SECONDS) shouldBe true
            service.close()
            (System.nanoTime() - started) shouldBeLessThan TimeUnit.SECONDS.toNanos(30)
            release.countDown()
        }

        test("the one log line carries counters only") {
            val directory = newDirectory()
            val mail = write(directory, "mail-inbox/0123456789abcdef.lmi", "secret")
            run(directory, identity)
            Files.delete(mail)
            val appender = ListAppender<ILoggingEvent>().also { it.start() }
            val root = LoggerFactory.getLogger(Logger.ROOT_LOGGER_NAME) as Logger
            root.addAppender(appender)
            try {
                run(directory, identity) { it.start() }
            } finally {
                root.detachAppender(appender)
            }
            val lines = appender.list.map { it.formattedMessage }.filter { it.startsWith("rollbackCheck") }
            lines shouldHaveSize 1
            lines.single() shouldContain "missing=1"
            lines.single() shouldContain "previousStop=clean"
            lines.single() shouldNotContain "0123456789abcdef"
            lines.single() shouldNotContain "mail-inbox/"
            lines.single() shouldNotContain directory.toString()
        }

        test("closing twice is harmless") {
            val service = service(newDirectory(), identity)
            service.checkBeforeOpen()
            service.close()
            service.close()
        }
    })
