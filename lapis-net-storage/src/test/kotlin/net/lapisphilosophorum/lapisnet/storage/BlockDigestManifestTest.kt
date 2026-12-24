package net.lapisphilosophorum.lapisnet.storage

import ch.qos.logback.classic.Logger
import ch.qos.logback.classic.spi.ILoggingEvent
import ch.qos.logback.core.read.ListAppender
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.shouldBe
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.networking.LapisNode
import org.slf4j.LoggerFactory
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.time.Duration.Companion.seconds

private const val HEADER = "lapis-test-index v1"

private fun digest(n: Int): ByteArray = blockDigest("block $n".toByteArray())

private fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }

private fun newManifest(
    dir: Path,
    max: Int = 100,
) = BlockDigestManifest(dir.resolve("test.manifest"), HEADER, max)

private fun posix(dir: Path) = "posix" in dir.fileSystem.supportedFileAttributeViews()

class BlockDigestManifestTest :
    FunSpec({
        test("rawBlockCid equals the CID NabuStorage.put derives").config(timeout = 90.seconds) {
            val node = LapisNode.create(DualKeyIdentity.generate())
            node.start(bootstrapPeers = emptyList())
            try {
                val storage = NabuStorage.attach(node, Files.createTempDirectory("bdm-cid"))
                val bytes = "some block".toByteArray()
                storage.put(bytes) shouldBe rawBlockCid(bytes)
                rawBlockCidOfDigest(blockDigest(bytes)) shouldBe rawBlockCid(bytes)
                storage.stop()
            } finally {
                node.stop()
            }
        }

        test("round trip keeps the order and is idempotent per digest") {
            val dir = Files.createTempDirectory("bdm-rt")
            val m = newManifest(dir)
            (1..5).forEach { m.append(digest(it)) shouldBe true }
            m.append(digest(3)) shouldBe true
            m.close()
            val loaded = newManifest(dir).load()
            loaded.digests.map { hex(it) } shouldBe (1..5).map { hex(digest(it)) }
            loaded.needsCompaction shouldBe false
            loaded.foreign shouldBe false
            Files.readAllLines(dir.resolve("test.manifest")).size shouldBe 6
        }

        test("junk lines are skipped and counted, a cut-off last line too, and the next append is clean") {
            val dir = Files.createTempDirectory("bdm-junk")
            val good1 = hex(digest(1))
            val good2 = hex(digest(2))
            val text =
                listOf(
                    HEADER,
                    good1,
                    good1.dropLast(1),
                    good1 + "0",
                    good2.uppercase(),
                    "z".repeat(64),
                    "$good2\r",
                    good2,
                ).joinToString("\n") + "\n" + hex(digest(3)).take(20)
            Files.write(dir.resolve("test.manifest"), text.toByteArray())
            val m = newManifest(dir)
            val loaded = m.load()
            loaded.digests.map { hex(it) } shouldBe listOf(good1, good2)
            loaded.skippedLines shouldBe 6
            loaded.needsCompaction shouldBe true
            m.append(digest(4)) shouldBe true
            // the cut-off line is terminated, not glued to the new entry
            Files.readAllLines(dir.resolve("test.manifest")).last() shouldBe hex(digest(4))
            m.compact(loaded.digests + digest(4))
            Files.readAllLines(dir.resolve("test.manifest")) shouldBe
                listOf(HEADER, good1, good2, hex(digest(4)))
        }

        test("an unknown header is foreign: nothing loaded, nothing written, bytes unchanged") {
            val dir = Files.createTempDirectory("bdm-foreign")
            val file = dir.resolve("test.manifest")
            val content = "lapis-test-index v2\n${hex(digest(1))}\n".toByteArray()
            Files.write(file, content)
            val m = newManifest(dir)
            val loaded = m.load()
            loaded.foreign shouldBe true
            loaded.digests.shouldBeEmpty()
            m.append(digest(2)) shouldBe false
            m.compact(listOf(digest(2)))
            Files.readAllBytes(file).contentEquals(content) shouldBe true
        }

        test("a header cut off at creation is rewritten") {
            val dir = Files.createTempDirectory("bdm-cut")
            Files.write(dir.resolve("test.manifest"), HEADER.take(5).toByteArray())
            val m = newManifest(dir)
            m.load().foreign shouldBe false
            m.append(digest(1)) shouldBe true
            Files.readAllLines(dir.resolve("test.manifest")) shouldBe listOf(HEADER, hex(digest(1)))
        }

        test("reading is bounded: oversized files give at most maxEntries and are compacted down") {
            val dir = Files.createTempDirectory("bdm-big")
            val file = dir.resolve("test.manifest")
            val text = HEADER + "\n" + (1..50).joinToString("") { hex(digest(it)) + "\n" }
            Files.write(file, text.toByteArray())
            val m = newManifest(dir, max = 10)
            val loaded = m.load()
            loaded.digests.size shouldBe 10
            loaded.oversized shouldBe true
            loaded.needsCompaction shouldBe true
            // an oversized file is not extended before it was compacted
            m.append(digest(99)) shouldBe false
            m.compact(loaded.digests)
            Files.readAllLines(file).size shouldBe 11
            m.append(digest(99)) shouldBe false
        }

        test("append is refused once maxEntries lines are on file") {
            val dir = Files.createTempDirectory("bdm-cap")
            val m = newManifest(dir, max = 3)
            (1..3).forEach { m.append(digest(it)) shouldBe true }
            m.append(digest(4)) shouldBe false
            m.append(digest(2)) shouldBe true
            Files.readAllLines(dir.resolve("test.manifest")).size shouldBe 4
        }

        test("the own-entry reserve: foreign appends stop at maxEntries minus an eighth, own appends go on") {
            val dir = Files.createTempDirectory("bdm-own")
            val m = newManifest(dir, max = 16)
            (1..14).forEach { m.append(digest(it)) shouldBe true }
            m.append(digest(15)) shouldBe false
            m.append(digest(15), own = true) shouldBe true
            m.append(digest(16), own = true) shouldBe true
            m.append(digest(17), own = true) shouldBe false
            m.close()
            val loaded = newManifest(dir, max = 16).load()
            loaded.digests.size shouldBe 16
            loaded.digests.map { hex(it) }.contains(hex(digest(16))) shouldBe true
        }

        test("a directory or a symlink in place of the file counts as foreign") {
            val dir = Files.createTempDirectory("bdm-notfile")
            Files.createDirectory(dir.resolve("test.manifest"))
            val m = newManifest(dir)
            m.load().foreign shouldBe true
            m.append(digest(1)) shouldBe false

            val dir2 = Files.createTempDirectory("bdm-link")
            val target = dir2.resolve("target")
            Files.write(target, "$HEADER\n${hex(digest(1))}\n".toByteArray())
            try {
                Files.createSymbolicLink(dir2.resolve("test.manifest"), target)
            } catch (_: UnsupportedOperationException) {
                return@test
            }
            val m2 = newManifest(dir2)
            m2.load().foreign shouldBe true
            m2.append(digest(2)) shouldBe false
            Files.readAllLines(target).size shouldBe 2
        }

        test("permissions: file 0600, new parent 0700, an existing loose file is tightened") {
            val dir = Files.createTempDirectory("bdm-perm")
            if (!posix(dir)) return@test
            val nested = dir.resolve("sub")
            val m = BlockDigestManifest(nested.resolve("test.manifest"), HEADER, 10)
            m.append(digest(1)) shouldBe true
            PosixFilePermissions.toString(Files.getPosixFilePermissions(nested)) shouldBe "rwx------"
            PosixFilePermissions.toString(Files.getPosixFilePermissions(nested.resolve("test.manifest"))) shouldBe
                "rw-------"
            val loose = dir.resolve("loose.manifest")
            Files.write(loose, "$HEADER\n".toByteArray())
            Files.setPosixFilePermissions(loose, PosixFilePermissions.fromString("rw-r--r--"))
            BlockDigestManifest(loose, HEADER, 10).load()
            PosixFilePermissions.toString(Files.getPosixFilePermissions(loose)) shouldBe "rw-------"
        }

        test("compaction is atomic: stale temp files are removed on load, the temp file is owner-only") {
            val dir = Files.createTempDirectory("bdm-compact")
            val m = newManifest(dir)
            m.append(digest(1))
            val stale = dir.resolve(".test.manifest.abc.tmp")
            Files.write(stale, "stale".toByteArray())
            val other = dir.resolve(".other.manifest.abc.tmp")
            Files.write(other, "not ours".toByteArray())
            newManifest(dir).load()
            Files.exists(stale, LinkOption.NOFOLLOW_LINKS) shouldBe false
            Files.exists(other) shouldBe true
            m.compact(listOf(digest(2), digest(2), digest(3)))
            Files.readAllLines(dir.resolve("test.manifest")) shouldBe listOf(HEADER, hex(digest(2)), hex(digest(3)))
            Files.list(dir).use { s -> s.filter { it.fileName.toString().endsWith(".tmp") }.count() } shouldBe 1L
            m.append(digest(4)) shouldBe true
        }

        test("concurrent appends are complete and free of duplicates").config(timeout = 60.seconds) {
            val dir = Files.createTempDirectory("bdm-conc")
            val m = newManifest(dir, max = 10_000)
            val pool = Executors.newFixedThreadPool(8)
            val start = CountDownLatch(1)
            repeat(8) { t ->
                pool.execute {
                    start.await()
                    repeat(500) { i -> m.append(digest(t * 500 + i)) }
                }
            }
            start.countDown()
            pool.shutdown()
            pool.awaitTermination(50, TimeUnit.SECONDS) shouldBe true
            val lines = Files.readAllLines(dir.resolve("test.manifest"))
            lines.size shouldBe 4001
            lines.drop(1).toSet().size shouldBe 4000
            newManifest(dir, max = 10_000).load().skippedLines shouldBe 0
        }

        test("log lines carry no digest and no path") {
            val appender = ListAppender<ILoggingEvent>().also { it.start() }
            val logger = LoggerFactory.getLogger("net.lapisphilosophorum.lapisnet.storage") as Logger
            val oldLevel = logger.level
            logger.level = ch.qos.logback.classic.Level.TRACE
            logger.addAppender(appender)
            try {
                val dir = Files.createTempDirectory("bdm-log")
                val file = dir.resolve("test.manifest")
                Files.write(file, "$HEADER\n${hex(digest(1))}\njunk\n".toByteArray())
                val m = newManifest(dir)
                m.load()
                m.append(digest(2))
                m.compact(listOf(digest(1)))
                val text = appender.list.joinToString("\n") { it.formattedMessage }
                text.contains(hex(digest(1))) shouldBe false
                text.contains(dir.toString()) shouldBe false
            } finally {
                logger.detachAppender(appender)
                logger.level = oldLevel
            }
        }

        test("forget removes the given lines, keeps the order of the rest and counts only listed digests") {
            val dir = Files.createTempDirectory("bdm-forget")
            val m = newManifest(dir)
            (1..5).forEach { m.append(digest(it)) }
            m.forget(listOf(digest(2), digest(4), digest(99))) shouldBe 2
            Files.readAllLines(dir.resolve("test.manifest")) shouldBe
                listOf(HEADER, hex(digest(1)), hex(digest(3)), hex(digest(5)))
            // appending afterwards keeps the append order
            m.append(digest(6))
            Files.readAllLines(dir.resolve("test.manifest")).last() shouldBe hex(digest(6))
        }

        test("forget of an unknown digest is a no-op and does not touch the file") {
            val dir = Files.createTempDirectory("bdm-forget-none")
            val m = newManifest(dir)
            m.append(digest(1))
            val before = Files.getLastModifiedTime(dir.resolve("test.manifest"))
            m.forget(listOf(digest(42))) shouldBe 0
            Files.getLastModifiedTime(dir.resolve("test.manifest")) shouldBe before
        }

        test("forget never touches a foreign file") {
            val dir = Files.createTempDirectory("bdm-forget-foreign")
            val file = dir.resolve("test.manifest")
            Files.writeString(file, "somebody else's file\n${hex(digest(1))}\n")
            val before = Files.readString(file)
            newManifest(dir).forget(listOf(digest(1))) shouldBe 0
            Files.readString(file) shouldBe before
        }

        test("after forget, append works again up to the cap") {
            val dir = Files.createTempDirectory("bdm-forget-cap")
            val m = newManifest(dir, max = 8)
            // the cap for foreign (gossip) entries is 8 - 8/8 = 7
            (1..7).forEach { m.append(digest(it)) shouldBe true }
            m.append(digest(8)) shouldBe false
            m.forget((1..3).map { digest(it) }) shouldBe 3
            (8..10).forEach { m.append(digest(it)) shouldBe true }
            m.append(digest(11)) shouldBe false
        }
    })
