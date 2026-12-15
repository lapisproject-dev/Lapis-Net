package net.lapisphilosophorum.lapisnet.mail

import ch.qos.logback.classic.Logger
import ch.qos.logback.classic.spi.ILoggingEvent
import ch.qos.logback.core.read.ListAppender
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldContainExactlyInAnyOrder
import io.kotest.matchers.ints.shouldBeGreaterThan
import io.kotest.matchers.ints.shouldBeLessThanOrEqual
import io.kotest.matchers.longs.shouldBeLessThanOrEqual
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldNotContain
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
import net.lapisphilosophorum.lapisnet.storage.atrest.AtRestAead
import net.lapisphilosophorum.lapisnet.storage.atrest.AtRestKeys
import org.slf4j.LoggerFactory
import java.io.IOException
import java.nio.file.FileSystems
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.FileTime
import java.nio.file.attribute.PosixFilePermissions
import java.security.SecureRandom
import java.time.Duration
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread
import kotlin.io.path.exists
import kotlin.io.path.listDirectoryEntries
import kotlin.io.path.name

private class Inbox(
    val directory: Path,
    keys: Secp256k1KeyPair,
    cap: Int = InboxIndex.MAX_TRACKED_MESSAGES,
    rate: Long = 1L shl 30,
    burst: Long = 1L shl 30,
    flushDelay: Duration = Duration.ofSeconds(5),
    val executor: ManualMailExecutor? = ManualMailExecutor(),
) {
    val index = InboxIndex(cap)
    val store =
        EncryptedFileMailFolderStore.openInbox(directory, keys, index, rate, burst, flushDelay, executor)
    val result get() = store.loadResult as EncryptedFileMailFolderStore.LoadResult.Loaded

    fun ids() = index.latest().map { it.id() }

    fun files() = mailFiles(directory, ".lmi")

    fun file(message: InboxMessage): Path =
        directory.resolve(hexString(store.tagFor(message.envelope.contentId())) + ".lmi")

    fun close() = store.close()
}

private class Sent(
    val directory: Path,
    keys: Secp256k1KeyPair,
    cap: Int = SentFolder.MAX_TRACKED_SENT_MESSAGES,
) {
    val folder = SentFolder(cap)
    val store =
        EncryptedFileMailFolderStore.openSent(directory, keys, folder, executor = ManualMailExecutor())
    val result get() = store.loadResult as EncryptedFileMailFolderStore.LoadResult.Loaded

    fun ids() = folder.latest().map { it.id() }

    fun files() = mailFiles(directory, ".lms")

    fun close() = store.close()
}

private val me = Secp256k1KeyPair.generate()
private val other = Secp256k1KeyPair.generate()

private fun mailToMe(
    subject: String = "s",
    hybrid: Boolean = false,
    attachments: List<AttachmentRef> = emptyList(),
) = testMail(other, listOf(me.publicKey), subject, hybrid = hybrid, attachments = attachments)

private fun mailFromMe(
    subject: String = "s",
    hybrid: Boolean = false,
    attachments: List<AttachmentRef> = emptyList(),
) = testMail(me, listOf(other.publicKey), subject, hybrid = hybrid, attachments = attachments)

private fun snapshot(directory: Path): Map<String, Pair<String, FileTime>> =
    directory.listDirectoryEntries().associate {
        it.name to (hexString(Files.readAllBytes(it)) to Files.getLastModifiedTime(it))
    }

/** Puts [content] at [file] and expects it to be set aside on load, never loaded, never overwritten. */
private fun expectInboxAside(
    directory: Path,
    file: Path,
    content: ByteArray,
) {
    Files.write(file, content)
    val opened = Inbox(directory, me)
    opened.ids() shouldBe emptyList()
    opened.result.setAside shouldBe 1
    file.exists() shouldBe false
    opened.close()
    Files.readAllBytes(file.resolveSibling(file.name + ".unreadable")).contentEquals(content) shouldBe true
}

private fun inboxPlain(
    message: SentMessage,
    envelopeBytes: ByteArray = MessageEnvelopeCodec.encode(message.envelope),
    body: ByteArray = MailFrameCodec.decode(message.frameBytes).bodyBytes,
) = MailFolderFileCodec.encodeInbox(0, envelopeBytes, body)

private val posix = "posix" in FileSystems.getDefault().supportedFileAttributeViews()

class EncryptedFileMailFolderStoreTest :
    FunSpec({
        test("inbox mail, plain and sealed, survives a restart in order") {
            val directory = mailDirectory("mail-inbox")
            val plain = mailToMe("plain", attachments = listOf(testAttachment())).received()
            val sealed = mailToMe("sealed", hybrid = true, attachments = listOf(testAttachment(2))).received()
            val headers =
                testMail(other, listOf(me.publicKey), headers = mapOf("z" to "1", "a" to "2", "ä" to "3")).received()
            val first = Inbox(directory, me)
            listOf(plain, sealed, headers).forEach { first.index.add(it) shouldBe true }
            first.close()
            first.store.unpersistable.get() shouldBe 0

            val second = Inbox(directory, me)
            second.ids() shouldBe listOf(plain.id(), sealed.id(), headers.id())
            val restored = second.index.latest()
            restored[0].body!!.subject shouldBe "plain"
            restored[0]
                .body!!
                .attachments
                .single()
                .encryptionKey!!
                .toList() shouldBe
                testAttachment().encryptionKey!!.toList()
            val opened = (restored[1].payload as InboxPayload.Sealed).sealedBody
            HybridEcies.open(restored[1].envelope, opened, me).subject shouldBe "sealed"
            restored[2].body!!.headers shouldBe headers.body!!.headers
            if (posix) {
                PosixFilePermissions.toString(Files.getPosixFilePermissions(directory)) shouldBe "rwx------"
                second.files().forEach {
                    PosixFilePermissions.toString(Files.getPosixFilePermissions(it)) shouldBe "rw-------"
                }
            }
            second.close()
        }

        test("sent mail survives a restart with bodies, attachment keys, frame and envelope CID") {
            val directory = mailDirectory("mail-sent")
            val plain = mailFromMe("plain")
            val sealed = mailFromMe("sealed", hybrid = true, attachments = listOf(testAttachment(3)))
            val first = Sent(directory, me)
            first.folder.add(plain)
            first.folder.add(sealed)
            first.close()

            val second = Sent(directory, me)
            second.ids() shouldBe listOf(plain.id(), sealed.id())
            second.folder.latest().zip(listOf(plain, sealed)).forEach { (restored, original) ->
                restored.body.subject shouldBe original.body.subject
                restored.bodyCid shouldBe original.bodyCid
                restored.sealedBody shouldBe original.sealedBody
                restored.frameBytes.toList() shouldBe original.frameBytes.toList()
                restored.envelopeCid shouldBe original.envelopeCid
            }
            second.folder
                .latest()[1]
                .body.attachments
                .single()
                .encryptionKey!!
                .toList() shouldBe testAttachment(3).encryptionKey!!.toList()
            second.close()
        }

        test("damaged files are set aside, a newer format stays where it is") {
            val directory = mailDirectory("mail-inbox")
            val message = mailToMe().received()
            val first = Inbox(directory, me)
            first.index.add(message)
            val file = first.file(message)
            first.close()
            val good = Files.readAllBytes(file)

            expectInboxAside(directory, file, good.copyOf().also { it[30] = (it[30].toInt() xor 1).toByte() })
            // the first one now sits in ".unreadable"; remove it so the helper can check the second
            Files.delete(file.resolveSibling(file.name + ".unreadable"))
            expectInboxAside(directory, file, good.copyOf(good.size - 1))

            val newer = good.copyOf().also { it[4] = 2 }
            Files.write(file, newer)
            val opened = Inbox(directory, me)
            opened.ids() shouldBe emptyList()
            opened.result.foreign shouldBe 1
            // neither loaded nor overwritten
            opened.index.add(message) shouldBe true
            opened.close()
            Files.readAllBytes(file).contentEquals(newer) shouldBe true
        }

        test("two swapped files do not authenticate") {
            val directory = mailDirectory("mail-inbox")
            val a = mailToMe("a").received()
            val b = mailToMe("b").received()
            val first = Inbox(directory, me)
            first.index.add(a)
            first.index.add(b)
            val fileA = first.file(a)
            val fileB = first.file(b)
            first.close()
            val contentA = Files.readAllBytes(fileA)
            Files.write(fileA, Files.readAllBytes(fileB))
            Files.write(fileB, contentA)
            val second = Inbox(directory, me)
            second.ids() shouldBe emptyList()
            second.result.setAside shouldBe 2
            second.close()
        }

        test("authentic inbox files that fail the checks of a fresh mail are set aside") {
            val good = mailToMe()
            val tampered = MessageEnvelopeCodec.encode(good.envelope).also { it[it.size - 1]++ }
            val elsewhere = testMail(other, listOf(Secp256k1KeyPair.generate().publicKey))
            val wrongBody = MailFrameCodec.decode(mailToMe("other body").frameBytes).bodyBytes
            val cases =
                listOf(
                    MessageEnvelopeCodec.decode(tampered).contentId() to inboxPlain(good, envelopeBytes = tampered),
                    good.envelope.contentId() to inboxPlain(good, body = wrongBody),
                    elsewhere.envelope.contentId() to inboxPlain(elsewhere),
                    // right content, name of another mail
                    elsewhere.envelope.contentId() to inboxPlain(good),
                )
            for ((contentId, plain) in cases) {
                val directory = mailDirectory("mail-inbox")
                Files.createDirectories(directory)
                val crafter = Inbox(mailDirectory("crafter"), me)
                val tag = crafter.store.tagFor(contentId)
                expectInboxAside(directory, directory.resolve(hexString(tag) + ".lmi"), crafter.store.seal(tag, plain))
                crafter.close()
            }
        }

        test("authentic sent files that are not this node's own consistent mail are set aside") {
            val foreign = testMail(other, listOf(me.publicKey))
            val sealed = mailFromMe("real", hybrid = true)
            val lie = MessageBodyCodec.encode(MessageBody("lie", "lie"))
            val cases =
                listOf(
                    foreign to
                        MailFolderFileCodec.encodeSent(
                            0,
                            MessageEnvelopeCodec.encode(foreign.envelope),
                            MessageBodyCodec.encode(foreign.body),
                            null,
                        ),
                    sealed to
                        MailFolderFileCodec.encodeSent(
                            0,
                            MessageEnvelopeCodec.encode(sealed.envelope),
                            lie,
                            SealedBodyCodec.encode(sealed.sealedBody!!),
                        ),
                )
            for ((message, plain) in cases) {
                val directory = mailDirectory("mail-sent")
                Files.createDirectories(directory)
                val crafter = Sent(mailDirectory("crafter"), me)
                val tag = crafter.store.tagFor(message.envelope.contentId())
                val file = directory.resolve(hexString(tag) + ".lms")
                Files.write(file, crafter.store.seal(tag, plain))
                crafter.close()
                val opened = Sent(directory, me)
                opened.ids() shouldBe emptyList()
                opened.result.setAside shouldBe 1
                file.exists() shouldBe false
                opened.close()
            }
        }

        test("a directory of another identity is not touched") {
            val directory = mailDirectory("mail-inbox")
            val first = Inbox(directory, me)
            first.index.add(mailToMe().received())
            first.close()
            val before = snapshot(directory)

            val stranger = Secp256k1KeyPair.generate()
            val second = Inbox(directory, stranger)
            second.store.loadResult shouldBe EncryptedFileMailFolderStore.LoadResult.ForeignDirectory
            second.ids() shouldBe emptyList()
            second.index.add(testMail(other, listOf(stranger.publicKey)).received()) shouldBe true
            second.close()
            snapshot(directory) shouldBe before
        }

        test("keys are separate per folder and from the DM history") {
            val directory = mailDirectory("mail-inbox")
            val message = mailToMe().received()
            val first = Inbox(directory, me)
            first.index.add(message)
            val file = first.file(message)
            first.close()
            val bytes = Files.readAllBytes(file)

            // the same bytes, relabelled as a sent file, in a sent directory
            val sentDirectory = mailDirectory("mail-sent")
            Files.createDirectories(sentDirectory)
            val relabelled = bytes.copyOf().also { "LNMS".toByteArray().copyInto(it) }
            Files.write(sentDirectory.resolve(file.name.removeSuffix(".lmi") + ".lms"), relabelled)
            val sent = Sent(sentDirectory, me)
            sent.ids() shouldBe emptyList()
            sent.result.setAside shouldBe 1
            sent.close()

            for (info in listOf("LapisNet:dm-history:aead:v1", "LapisNet:mail-sent:aead:v1")) {
                val aead =
                    AtRestAead(AtRestKeys.hkdf(me.privateKey.bytes, info.toByteArray()), SecureRandom())
                val aad =
                    bytes.copyOf(5) +
                        java.security.MessageDigest
                            .getInstance("SHA-256")
                            .digest(me.publicKey.bytes) +
                        file.name.removeSuffix(".lmi").hexToByteArray()
                aead.open(bytes, 5 + AtRestAead.NONCE_LENGTH, aad) shouldBe null
            }
        }

        test("an evicted mail loses its file, one evicted before it was written is never written") {
            val directory = mailDirectory("mail-inbox")
            val store = Inbox(directory, me, cap = 2)
            val mails = (1..3).map { mailToMe("m$it").received() }
            store.index.add(mails[0])
            store.index.add(mails[1])
            store.store.flushNow()
            store.files().size shouldBe 2
            store.index.add(mails[2])
            store.store.flushNow()
            store.files().map { it.name } shouldContainExactlyInAnyOrder
                listOf(store.file(mails[1]).name, store.file(mails[2]).name)

            val more = (4..6).map { mailToMe("m$it").received() }
            more.forEach(store.index::add)
            val writes = store.store.writes.get()
            store.store.flushNow()
            store.store.writes.get() shouldBe writes + 2
            store.files().size shouldBe 2
            store.close()
        }

        test("on load the newest mails up to the cap are kept and the rest deleted") {
            val directory = mailDirectory("mail-inbox")
            val mails = (1..5).map { mailToMe("m$it").received() }
            val first = Inbox(directory, me)
            mails.forEach(first.index::add)
            first.close()

            val second = Inbox(directory, me, cap = 3)
            second.ids() shouldBe mails.takeLast(3).map { it.id() }
            second.result.dropped shouldBe 2
            second.files().size shouldBe 3
            // later mail is ordered after the restored one
            val next = mailToMe("next").received()
            second.index.add(next)
            second.close()
            val third = Inbox(directory, me, cap = 3)
            third.ids() shouldBe mails.takeLast(2).map { it.id() } + next.id()
            third.close()
        }

        test("the scan is bounded") {
            val directory = mailDirectory("mail-inbox")
            Files.createDirectories(directory)
            repeat(70) { Files.write(directory.resolve("%064x.lmi".format(it)), byteArrayOf(1)) }
            val store = Inbox(directory, me, cap = 1)
            store.result.setAside shouldBe 66
            store.files().size shouldBe 4
            store.close()
        }

        test("a flood of strangers is limited by the inbox budget and does not delay the sent folder") {
            val rate = 16L * 1024
            val burst = 64L * 1024
            val directory = mailDirectory("mail-inbox")
            var now = 0L
            val inbox = Inbox(directory, me, cap = 50, rate = rate, burst = burst)
            inbox.store.nanoTime = { now }
            var seconds = 0
            repeat(100) {
                repeat(10) {
                    val sender = Secp256k1KeyPair.generate()
                    inbox.index.add(testMail(sender, listOf(me.publicKey)).received())
                }
                now += 1_000_000_000
                seconds++
                inbox.store.flushCycleNow()
            }
            // every file is charged at least MIN_MAIL_WRITE_COST
            inbox.store.writes.get() shouldBeLessThanOrEqual (burst + rate * seconds) / MIN_MAIL_WRITE_COST + 1
            inbox.store.bytesWritten.get() shouldBeLessThanOrEqual burst + rate * seconds + 16 * 1024
            inbox.files().size shouldBeLessThanOrEqual 50
            // evicted entries left the queue: at most the cap of writes plus the deletions of written ones
            inbox.store.pendingCount() shouldBeLessThanOrEqual 100

            val sent = Sent(mailDirectory("mail-sent"), me)
            sent.folder.add(mailFromMe())
            sent.store.flushCycleNow()
            sent.files().size shouldBe 1
            sent.close()
            inbox.close()
        }

        test("concurrent adds, evictions and flushes leave index and disk consistent") {
            val directory = mailDirectory("mail-inbox")
            val store = Inbox(directory, me, cap = 20, flushDelay = Duration.ofMillis(1), executor = null)
            val mails = (1..8).map { t -> (1..50).map { mailToMe("t$t-$it").received() } }
            val running = AtomicBoolean(true)
            val flusher = thread { while (running.get()) store.store.flushCycleNow() }
            val writers = mails.map { list -> thread { list.forEach(store.index::add) } }
            writers.forEach { it.join(30_000) }
            running.set(false)
            flusher.join(30_000)
            writers.none { it.isAlive } shouldBe true
            flusher.isAlive shouldBe false
            val expected = store.ids()
            store.close()
            store.files().size shouldBe 20

            val second = Inbox(directory, me, cap = 20)
            second.ids() shouldBe expected
            second.close()
        }

        test("close writes everything regardless of the budget and nothing afterwards") {
            val directory = mailDirectory("mail-inbox")
            val store = Inbox(directory, me, rate = 1, burst = 1)
            repeat(10) { store.index.add(mailToMe("m$it").received()) }
            store.store.flushCycleNow()
            store.files().size shouldBe 1
            store.close()
            store.files().size shouldBe 10
            val writes = store.store.writes.get()
            store.index.add(mailToMe("late").received()) shouldBe true
            store.close()
            store.store.writes.get() shouldBe writes
            store.files().size shouldBe 10
        }

        test("a failed write is tried again") {
            val directory = mailDirectory("mail-inbox")
            val store = Inbox(directory, me)
            val message = mailToMe().received()
            val other = mailToMe("second").received()
            var fail = true
            store.store.writeHook = { if (fail) throw IOException("boom") }
            store.index.add(message)
            store.store.flushCycleNow()
            store.store.writeFailures.get() shouldBe 1
            // a waiting failure does not block a newer mail, and is left to the retry
            fail = false
            store.index.add(other)
            store.store.flushCycleNow()
            store.files().map { it.name } shouldBe listOf(store.file(other).name)
            store.executor!!.runPending()
            store.files().size shouldBe 2
            store.close()
        }

        test("nothing sensitive is logged or printed") {
            val root = LoggerFactory.getLogger(org.slf4j.Logger.ROOT_LOGGER_NAME) as Logger
            val appender = ListAppender<ILoggingEvent>().apply { start() }
            root.addAppender(appender)
            try {
                val directory = mailDirectory("very-secret-directory")
                val message = mailToMe("very secret subject").received()
                val store = Inbox(directory, me)
                store.store.writeHook = { throw IOException(directory.toString()) }
                store.index.add(message)
                store.store.flushCycleNow()
                store.close()
                store.store.writeHook = null
                val second = Inbox(directory, me)
                second.index.add(message)
                val file = second.file(message)
                second.close()
                Files.write(file, byteArrayOf(1, 2, 3))
                val third = Inbox(directory, me)
                val text = third.store.toString()
                third.close()
                Inbox(directory, Secp256k1KeyPair.generate()).close()

                val logged =
                    appender.list.joinToString("\n") {
                        it.formattedMessage + (it.throwableProxy?.message ?: "")
                    } + "\n" + text
                appender.list.size shouldBeGreaterThan 0
                listOf(
                    "very secret",
                    "very-secret-directory",
                    hexString(me.privateKey.bytes),
                    hexString(me.publicKey.bytes),
                    hexString(other.publicKey.bytes),
                    file.name.removeSuffix(".lmi"),
                ).forEach { logged shouldNotContain it }
            } finally {
                root.detachAppender(appender)
            }
        }
    })
