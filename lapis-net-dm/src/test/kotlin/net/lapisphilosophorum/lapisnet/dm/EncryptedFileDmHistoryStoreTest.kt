package net.lapisphilosophorum.lapisnet.dm

import ch.qos.logback.classic.Logger
import ch.qos.logback.classic.spi.ILoggingEvent
import ch.qos.logback.core.read.ListAppender
import io.ipfs.cid.Cid
import io.ipfs.multihash.Multihash
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldContainExactlyInAnyOrder
import io.kotest.matchers.ints.shouldBeLessThanOrEqual
import io.kotest.matchers.longs.shouldBeGreaterThanOrEqual
import io.kotest.matchers.longs.shouldBeLessThanOrEqual
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.string.shouldNotContain
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.slf4j.LoggerFactory
import java.nio.ByteBuffer
import java.nio.file.FileSystems
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.FileTime
import java.nio.file.attribute.PosixFilePermissions
import java.time.Duration
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import kotlin.io.path.exists
import kotlin.io.path.fileSize
import kotlin.io.path.listDirectoryEntries
import kotlin.io.path.name

/** Delayed tasks only run when the test says so; `submit` still runs on the pool. */
private class ManualExecutor : ScheduledThreadPoolExecutor(1) {
    private val pending = ConcurrentLinkedQueue<Runnable>()

    override fun schedule(
        command: Runnable,
        delay: Long,
        unit: TimeUnit,
    ): ScheduledFuture<*> {
        pending.add(command)
        return super.schedule(Runnable {}, 1, TimeUnit.DAYS)
    }

    fun runPending() {
        while (true) (pending.poll() ?: return).run()
    }
}

private class Session(
    val store: DmStore,
    val history: EncryptedFileDmHistoryStore,
    val result: EncryptedFileDmHistoryStore.LoadResult,
) {
    fun close() = history.close()
}

private fun open(
    directory: Path,
    identity: DualKeyIdentity,
    maxPerPeer: Int = DmStore.MAX_HISTORY_PER_PEER,
    maxPeers: Int = DmStore.MAX_TRACKED_PEERS,
    maxBytes: Long = DmStore.MAX_HISTORY_BYTES_PER_PEER,
    flushDelay: Duration = Duration.ofSeconds(5),
    executor: ScheduledThreadPoolExecutor? = null,
    writeBudget: DmHistoryWriteBudget = DmHistoryWriteBudget(),
): Session {
    val store = DmStore(maxPerPeer, maxPeers, maxBytes)
    val history =
        EncryptedFileDmHistoryStore(
            directory,
            identity,
            maxPerPeer,
            maxPeers,
            maxBytes,
            flushDelay,
            executor = executor,
            writeBudget = writeBudget,
        )
    val result = history.load()
    if (result is EncryptedFileDmHistoryStore.LoadResult.Loaded) store.restore(result.histories)
    history.bind(store)
    return Session(store, history, result)
}

private fun newDirectory(): Path = Files.createTempDirectory("dm-history-test").resolve("dm-history")

private fun newPeer(): Secp256k1PublicKey = Secp256k1KeyPair.generate().publicKey

private fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }

private fun testCid(seed: Byte): Cid = Cid.buildCidV1(Cid.Codec.Raw, Multihash.Type.sha2_256, ByteArray(32) { seed })

private fun DmStore.out(
    peer: Secp256k1PublicKey,
    body: String,
    epoch: Long = 1,
) = recordOutbound(peer, DmContent(body), DmDeliveryState.SENT, epochSecond = epoch)

private fun DmStore.inbound(
    peer: Secp256k1PublicKey,
    content: DmContent,
    epoch: Long,
    quarantined: Boolean = false,
) = recordInbound(DmInboundMessage(peer, ByteArray(0), content, quarantined, ByteArray(32), epoch))

private fun DmStore.bodies(peer: Secp256k1PublicKey) = historyFor(peer).map { it.content.body }

/** DmContent has no equals, so entries are compared field by field. */
private fun fields(entry: DmHistoryEntry): List<Any?> =
    listOf(
        entry.peer,
        entry.epochSecond,
        entry.content.body,
        entry.content.attachments,
        entry.content.firstContactDeposit,
    ) +
        when (entry) {
            is DmHistoryEntry.Inbound -> listOf("in", entry.quarantined)
            is DmHistoryEntry.Outbound -> listOf("out", entry.deliveryState, entry.route)
        }

private fun Session.fileOf(
    directory: Path,
    peer: Secp256k1PublicKey,
): Path = directory.resolve(hex(history.tagFor(peer)) + ".dmh")

private fun snapshotFiles(directory: Path): Map<String, Pair<String, FileTime>> =
    directory.listDirectoryEntries().associate {
        it.name to (hex(Files.readAllBytes(it)) to Files.getLastModifiedTime(it))
    }

private val posix = "posix" in FileSystems.getDefault().supportedFileAttributeViews()

/** One conversation on disk; returns (directory, identity, peer, file). */
private fun writtenOnce(): Triple<Path, DualKeyIdentity, Pair<Secp256k1PublicKey, Path>> {
    val directory = newDirectory()
    val identity = DualKeyIdentity.generate()
    val peer = newPeer()
    val session = open(directory, identity)
    session.store.out(peer, "secret body")
    val file = session.fileOf(directory, peer)
    session.close()
    return Triple(directory, identity, peer to file)
}

private fun expectSetAside(
    directory: Path,
    identity: DualKeyIdentity,
    peer: Secp256k1PublicKey,
    file: Path,
    bytes: ByteArray,
) {
    Files.write(file, bytes)
    val session = open(directory, identity)
    session.store.historyFor(peer) shouldBe emptyList()
    file.exists() shouldBe false
    val aside = file.resolveSibling(file.name + ".unreadable")
    Files.readAllBytes(aside).contentEquals(bytes) shouldBe true
    // a new record creates a new file, the aside one stays as it is
    session.store.out(peer, "fresh")
    session.close()
    Files.readAllBytes(aside).contentEquals(bytes) shouldBe true
    val again = open(directory, identity)
    again.store.bodies(peer) shouldBe listOf("fresh")
    again.close()
}

class EncryptedFileDmHistoryStoreTest :
    FunSpec({
        test("everything survives a restart, field by field and in order") {
            val directory = newDirectory()
            val identity = DualKeyIdentity.generate()
            val attachments =
                (1..4).map {
                    DmAttachmentRef(
                        testCid(it.toByte()),
                        "Ünïcode-名前-$it.bin",
                        "application/x-test",
                        1000L + it,
                        ByteArray(32) { _ -> it.toByte() },
                    )
                }
            val deposit =
                DmFirstContactDeposit(ByteArray(32) { 5 }, ByteArray(32) { 6 }, "lnbc1invoice", 1234)
            val peerA = newPeer()
            val peerB = newPeer()
            val first = open(directory, identity)
            var epoch = 100L
            first.store.inbound(peerA, DmContent("q", attachments, deposit), epoch++, quarantined = true)
            first.store.inbound(peerA, DmContent(""), epoch++)
            for (state in DmDeliveryState.entries) {
                for (route in DmRoute.entries) {
                    first.store.recordOutbound(peerA, DmContent("o", attachments), state, epoch++, route)
                }
            }
            first.store.inbound(peerB, DmContent("x".repeat(DmContentCodec.MAX_DM_BODY_BYTES)), epoch++)
            val expected = listOf(peerA, peerB).associateWith { first.store.historyFor(it).map(::fields) }
            val order = first.store.peers()
            first.close()

            val second = open(directory, identity)
            second.store.peers() shouldBe order
            listOf(peerA, peerB).forEach { second.store.historyFor(it).map(::fields) shouldBe expected[it] }
            second.close()
        }

        test("the arithmetic entry size equals the encoded size") {
            val ref = DmAttachmentRef(testCid(1), "näme", "text/plain", 1, ByteArray(32))
            val deposit = DmFirstContactDeposit(ByteArray(32), ByteArray(32), "lnbc1", 1)
            listOf(DmContent("ü€"), DmContent("b", listOf(ref)), DmContent("b", listOf(ref), deposit)).forEach {
                DmHistoryFileCodec.entrySize(it) shouldBe DmContentCodec.encode(it).size + 16
            }
        }

        test("opening and closing without new records writes nothing") {
            val (directory, identity, _) = writtenOnce()
            val before = snapshotFiles(directory)
            open(directory, identity).close()
            snapshotFiles(directory) shouldBe before
        }

        test("many records before a flush are one write") {
            val executor = ManualExecutor()
            val session = open(newDirectory(), DualKeyIdentity.generate(), executor = executor)
            val peer = newPeer()
            repeat(300) { session.store.out(peer, "m$it") }
            executor.runPending()
            session.history.writes.get() shouldBe 1
            session.close()
        }

        test("a burst on the real writer is batched") {
            val session = open(newDirectory(), DualKeyIdentity.generate(), flushDelay = Duration.ofSeconds(2))
            val peer = newPeer()
            repeat(300) { session.store.out(peer, "m$it") }
            session.close()
            session.history.writes.get() shouldBeLessThanOrEqual 2
        }

        test("the caller thread does no I/O, the writer thread does") {
            val executor = ManualExecutor()
            val directory = newDirectory()
            val idle = open(directory, DualKeyIdentity.generate(), executor = executor)
            idle.store.out(newPeer(), "m")
            directory.exists() shouldBe false
            executor.shutdownNow()

            val session = open(newDirectory(), DualKeyIdentity.generate(), flushDelay = Duration.ofMillis(20))
            val threads = ConcurrentLinkedQueue<String>()
            session.history.writeHook = { threads.add(Thread.currentThread().name) }
            session.store.out(newPeer(), "m")
            session.close()
            threads.toSet() shouldBe setOf("lapis-dm-history-writer")
        }

        test("close flushes, is idempotent, and later records are not persisted and do not throw") {
            val directory = newDirectory()
            val identity = DualKeyIdentity.generate()
            val peer = newPeer()
            val late = newPeer()
            val session = open(directory, identity)
            session.store.out(peer, "before")
            val lateFile = session.fileOf(directory, late)
            session.close()
            session.close()
            session.store.out(late, "after")
            session.store.out(peer, "after")
            lateFile.exists() shouldBe false
            val again = open(directory, identity)
            again.store.bodies(peer) shouldBe listOf("before")
            again.store.historyFor(late) shouldBe emptyList()
            again.close()
        }

        test("a flipped byte in nonce, ciphertext or tag sets the file aside") {
            // version 2 with one segment: segCount at 5, key id from 7, nonce from 27, ciphertext from 39
            for (position in listOf<(Int) -> Int>({ 6 }, { 28 }, { 45 }, { it - 1 })) {
                val (directory, identity, written) = writtenOnce()
                val (peer, file) = written
                val other = newPeer()
                val extra = open(directory, identity)
                extra.store.out(other, "other")
                extra.close()
                val bytes = Files.readAllBytes(file)
                val index = position(bytes.size)
                bytes[index] = (bytes[index].toInt() xor 1).toByte()
                expectSetAside(directory, identity, peer, file, bytes)
                val check = open(directory, identity)
                check.store.bodies(other) shouldBe listOf("other")
                check.close()
            }
        }

        test("truncated, empty and magic-only files are set aside") {
            val (_, _, sample) = writtenOnce()
            val length = Files.readAllBytes(sample.second).size
            for (cut in listOf(0, 3, 4, 5, 16, 17, 32, 33, length - 1)) {
                val (directory, identity, written) = writtenOnce()
                val (peer, file) = written
                expectSetAside(directory, identity, peer, file, Files.readAllBytes(file).copyOf(cut))
            }
        }

        test("an oversized file is set aside") {
            val (directory, identity, written) = writtenOnce()
            val (peer, file) = written
            val budget = 1000L
            val limit = 17 + 16 + 35 + budget.toInt() + DmHistoryFileCodec.MAX_ENTRY_BYTES
            Files.write(file, ByteArray(limit + 1))
            val session = open(directory, identity, maxBytes = budget)
            session.store.historyFor(peer) shouldBe emptyList()
            file.resolveSibling(file.name + ".unreadable").fileSize() shouldBe limit + 1L
            session.close()
        }

        test("a directory or a symlink in place of a file is left alone and never written") {
            assumeTrue(posix)
            val directory = newDirectory()
            val identity = DualKeyIdentity.generate()
            val asDirectory = newPeer()
            val asLink = newPeer()
            val setup = open(directory, identity)
            setup.store.out(newPeer(), "creates the directory")
            val directoryPath = setup.fileOf(directory, asDirectory)
            val linkPath = setup.fileOf(directory, asLink)
            setup.close()
            Files.createDirectory(directoryPath)
            val target = Files.createTempFile("target", ".bin")
            Files.write(target, byteArrayOf(1, 2, 3))
            Files.createSymbolicLink(linkPath, target)

            val session = open(directory, identity)
            session.store.out(asDirectory, "a")
            session.store.out(asLink, "b")
            session.close()

            Files.isDirectory(directoryPath) shouldBe true
            directoryPath.listDirectoryEntries() shouldBe emptyList()
            Files.isSymbolicLink(linkPath) shouldBe true
            Files.readAllBytes(target).toList() shouldBe listOf<Byte>(1, 2, 3)
        }

        test("swapping the files of two peers is rejected") {
            val directory = newDirectory()
            val identity = DualKeyIdentity.generate()
            val a = newPeer()
            val b = newPeer()
            val session = open(directory, identity)
            session.store.out(a, "a")
            session.store.out(b, "b")
            val fileA = session.fileOf(directory, a)
            val fileB = session.fileOf(directory, b)
            session.close()
            val bytesA = Files.readAllBytes(fileA)
            Files.write(fileA, Files.readAllBytes(fileB))
            Files.write(fileB, bytesA)

            val again = open(directory, identity)
            again.store.peers() shouldBe emptyList()
            (again.result as EncryptedFileDmHistoryStore.LoadResult.Loaded).setAside shouldBe 2
            again.close()
        }

        test("authentic but malformed plaintext is set aside, without content in the error") {
            val directory = newDirectory()
            val identity = DualKeyIdentity.generate()
            val peer = newPeer()
            val other = newPeer()
            val inbound = DmHistoryEntry.Inbound(peer, DmContent("very secret body"), 5)
            val outbound = DmHistoryEntry.Outbound(peer, DmContent("very secret body"), 5, DmDeliveryState.SENT)
            val good = DmHistoryFileCodec.encodePlain(peer, listOf(inbound))
            val goodOut = DmHistoryFileCodec.encodePlain(peer, listOf(outbound))

            fun ByteArray.with(
                index: Int,
                value: Int,
            ) = copyOf().also { it[index] = value.toByte() }
            val cases =
                mapOf(
                    "count above cap" to DmHistoryFileCodec.encodePlain(peer, List(3) { inbound }),
                    "count zero" to DmHistoryFileCodec.encodePlain(peer, emptyList()),
                    "other peer" to DmHistoryFileCodec.encodePlain(other, listOf(inbound)),
                    "kind" to good.with(35, 7),
                    "negative time" to good.with(36, 0x80),
                    "inbound flags" to good.with(44, 2),
                    "outbound flags" to goodOut.with(44, 1),
                    "state" to goodOut.with(45, 9),
                    "route" to goodOut.with(46, 9),
                    "length" to good.copyOf().also { ByteBuffer.wrap(it).putInt(47, Int.MAX_VALUE) },
                    "negative length" to good.copyOf().also { ByteBuffer.wrap(it).putInt(47, -1) },
                    "trailing" to good + byteArrayOf(0),
                    "inbound state" to good.with(45, 1),
                    "inbound route" to good.with(46, 1),
                )
            val probe = open(directory, identity)
            probe.store.out(newPeer(), "creates the directory")
            val tag = probe.history.tagFor(peer)
            val file = probe.fileOf(directory, peer)
            probe.close()

            for ((label, plain) in cases) {
                val sealer = EncryptedFileDmHistoryStore(directory, identity)
                Files.write(file, sealer.seal(tag, plain))
                sealer.close()
                val session = open(directory, identity, maxPerPeer = 2)
                (label to session.store.historyFor(peer)) shouldBe (label to emptyList())
                (label to file.exists()) shouldBe (label to false)
                session.close()
                Files.delete(file.resolveSibling(file.name + ".unreadable"))

                val error =
                    runCatching { DmHistoryFileCodec.decodePlain(plain, tag, probeTag(peer, tag), 2) }
                        .exceptionOrNull()
                (label to (error is MalformedDmHistoryException)) shouldBe (label to true)
                error!!.message!! shouldNotContain "secret"
            }
        }

        test("a file of a newer format is left in place and never overwritten") {
            val (directory, identity, written) = writtenOnce()
            val (peer, file) = written
            val bytes = Files.readAllBytes(file).also { it[4] = 3 }
            Files.write(file, bytes)
            val session = open(directory, identity)
            session.store.historyFor(peer) shouldBe emptyList()
            session.store.out(peer, "memory only")
            session.close()
            Files.readAllBytes(file).contentEquals(bytes) shouldBe true
        }

        test("another identity touches nothing and persists nothing") {
            val (directory, identity, written) = writtenOnce()
            val (peer, _) = written
            val before = snapshotFiles(directory)
            val stranger = open(directory, DualKeyIdentity.generate())
            stranger.result shouldBe EncryptedFileDmHistoryStore.LoadResult.ForeignDirectory
            stranger.store.peers() shouldBe emptyList()
            stranger.store.out(peer, "stranger")
            stranger.store.out(newPeer(), "stranger")
            stranger.close()
            snapshotFiles(directory) shouldBe before

            val owner = open(directory, identity)
            owner.store.bodies(peer) shouldBe listOf("secret body")
            owner.close()
        }

        test("without the owner marker each file is checked and the marker written again") {
            val (directory, identity, written) = writtenOnce()
            Files.delete(directory.resolve("owner.bin"))
            val session = open(directory, identity)
            session.store.bodies(written.first) shouldBe listOf("secret body")
            directory.resolve("owner.bin").exists() shouldBe true
            session.close()
        }

        test("the entry cap holds across a restart") {
            val directory = newDirectory()
            val identity = DualKeyIdentity.generate()
            val peer = newPeer()
            val session = open(directory, identity)
            repeat(600) { session.store.out(peer, "m$it", it.toLong()) }
            session.close()
            val again = open(directory, identity)
            again.store.bodies(peer) shouldBe (100 until 600).map { "m$it" }
            again.close()
        }

        test("the byte budget is the same in memory and on disk") {
            val directory = newDirectory()
            val identity = DualKeyIdentity.generate()
            val peer = newPeer()
            val session = open(directory, identity, maxBytes = 1000)
            repeat(10) { session.store.out(peer, "$it".padEnd(300, 'x'), it.toLong()) }
            val inMemory = session.store.bodies(peer)
            inMemory.size shouldBe 3
            session.close()
            val again = open(directory, identity, maxBytes = 1000)
            again.store.bodies(peer) shouldBe inMemory
            again.close()
        }

        test("an evicted peer's file is deleted") {
            val directory = newDirectory()
            val identity = DualKeyIdentity.generate()
            val peers = List(4) { newPeer() }
            val session = open(directory, identity, maxPeers = 3)
            peers.take(3).forEachIndexed { i, peer -> session.store.out(peer, "m", i.toLong()) }
            session.history.flushNow()
            val evictedFile = session.fileOf(directory, peers[0])
            evictedFile.exists() shouldBe true
            session.store.out(peers[3], "m", 3)
            session.close()
            evictedFile.exists() shouldBe false
            val again = open(directory, identity, maxPeers = 3)
            again.store.peers() shouldContainExactlyInAnyOrder peers.drop(1)
            again.close()
        }

        test("with more files than the cap the newest are kept") {
            val directory = newDirectory()
            val identity = DualKeyIdentity.generate()
            val peers = List(5) { newPeer() }
            val session = open(directory, identity)
            peers.forEachIndexed { i, peer -> session.store.out(peer, "m", i.toLong()) }
            session.close()
            val again = open(directory, identity, maxPeers = 3)
            again.store.peers() shouldBe listOf(peers[4], peers[3], peers[2])
            (again.result as EncryptedFileDmHistoryStore.LoadResult.Loaded).dropped shouldBe 2
            directory.listDirectoryEntries("*.dmh").size shouldBe 3
            again.close()
        }

        test("a flooding peer leaves the files of others untouched") {
            val directory = newDirectory()
            val identity = DualKeyIdentity.generate()
            val quiet = newPeer()
            val flooder = newPeer()
            val session = open(directory, identity, maxPerPeer = 20, maxBytes = 5000)
            session.store.out(quiet, "quiet")
            session.history.flushNow()
            val quietFile = session.fileOf(directory, quiet)
            val before = Files.readAllBytes(quietFile)
            repeat(400) { session.store.out(flooder, "y".repeat(2000)) }
            session.close()
            Files.readAllBytes(quietFile).contentEquals(before) shouldBe true
            session.store.bodies(quiet) shouldBe listOf("quiet")
        }

        test("evict and re-add before a flush writes the current state") {
            val directory = newDirectory()
            val identity = DualKeyIdentity.generate()
            val executor = ManualExecutor()
            val a = newPeer()
            val b = newPeer()
            val session = open(directory, identity, maxPeers = 1, executor = executor)
            session.store.out(a, "old")
            executor.runPending()
            session.store.out(b, "b")
            session.store.out(a, "new")
            val fileB = session.fileOf(directory, b)
            executor.runPending()
            fileB.exists() shouldBe false
            session.close()
            val again = open(directory, identity, maxPeers = 1)
            again.store.bodies(a) shouldBe listOf("new")
            again.close()
        }

        test("concurrent records and reads are persisted completely") {
            val directory = newDirectory()
            val identity = DualKeyIdentity.generate()
            val peers = List(20) { newPeer() }
            val session = open(directory, identity, flushDelay = Duration.ofMillis(10))
            val threads =
                List(16) { t ->
                    thread {
                        repeat(200) { i ->
                            session.store.out(peers[(t + i) % peers.size], "t$t-$i", i.toLong())
                            session.store.historyFor(peers[i % peers.size])
                            if (i % 20 == 0) session.store.peers()
                        }
                    }
                }
            threads.forEach { it.join() }
            session.close()
            val expected = peers.associateWith { session.store.bodies(it) }
            session.history.writeFailures.get() shouldBe 0
            directory.listDirectoryEntries("*.tmp") shouldBe emptyList()
            val again = open(directory, identity)
            peers.forEach { again.store.bodies(it) shouldBe expected[it] }
            again.close()
        }

        test("directory is 0700 and files are 0600") {
            assumeTrue(posix)
            val (directory, _, _) = writtenOnce()
            PosixFilePermissions.toString(Files.getPosixFilePermissions(directory)) shouldBe "rwx------"
            directory.listDirectoryEntries().forEach {
                PosixFilePermissions.toString(Files.getPosixFilePermissions(it)) shouldBe "rw-------"
            }
        }

        test("every write has a fresh nonce") {
            val directory = newDirectory()
            val peer = newPeer()
            val session = open(directory, DualKeyIdentity.generate())
            val tag = session.history.tagFor(peer)
            val plain = byteArrayOf(1, 2, 3)
            session.history.seal(tag, plain).toList() shouldNotBe session.history.seal(tag, plain).toList()
            session.close()
        }

        test("files that are no conversation do not count towards the scan limit") {
            val (directory, identity, written) = writtenOnce()
            val (peer, _) = written
            // far more than the limit for one conversation, so a limit on all entries would miss the file
            repeat(2_000) { Files.createFile(directory.resolve("junk-$it.unreadable")) }
            val session = open(directory, identity, maxPeers = 1)
            session.store.bodies(peer) shouldBe listOf("secret body")
            session.close()
        }

        test("rapid small messages to a full conversation do not rewrite it beyond the write budget") {
            val directory = newDirectory()
            val identity = DualKeyIdentity.generate()
            val peer = newPeer()
            val session =
                open(
                    directory,
                    identity,
                    maxBytes = 64L * 1024,
                    executor = ManualExecutor(),
                    writeBudget =
                        DmHistoryWriteBudget(
                            unsolicitedBytesPerSecond = 1024,
                            unsolicitedBurstBytes = 128L * 1024,
                        ),
                )
            var clock = 0L
            session.history.nanoTime = { clock }
            repeat(3) { session.store.inbound(peer, DmContent("x".repeat(20 * 1024)), it + 1L) }
            repeat(50) {
                session.store.inbound(peer, DmContent("small-$it"), 100L + it)
                session.history.flushCycleNow()
            }
            // about 60 KiB per rewrite out of a 128 KiB burst
            session.history.writes.get() shouldBe 2L
            clock += TimeUnit.SECONDS.toNanos(64)
            session.history.flushCycleNow()
            session.history.flushCycleNow()
            session.history.writes.get() shouldBe 3L

            // closing writes what the budget deferred
            session.store.inbound(peer, DmContent("last"), 1000)
            session.close()
            val again = open(directory, identity, maxBytes = 64L * 1024)
            again.store.bodies(peer).last() shouldBe "last"
            again.close()
        }

        test("many strangers are limited as a whole and do not delay a conversation we take part in") {
            val directory = newDirectory()
            val session =
                open(
                    directory,
                    DualKeyIdentity.generate(),
                    executor = ManualExecutor(),
                    writeBudget =
                        DmHistoryWriteBudget(
                            unsolicitedBytesPerSecond = 1,
                            unsolicitedBurstBytes = 4 * MIN_WRITE_COST,
                        ),
                )
            var clock = 0L
            session.history.nanoTime = { clock }
            val strangers = List(40) { newPeer() }
            strangers.forEach { session.store.inbound(it, DmContent("spam"), 1) }
            val friend = newPeer()
            session.store.out(friend, "hello")

            session.history.flushCycleNow()
            session.history.writes.get() shouldBe 5L
            session.fileOf(directory, friend).exists() shouldBe true
            // oldest first
            strangers.map { session.fileOf(directory, it).exists() } shouldBe List(40) { it < 4 }

            clock += TimeUnit.SECONDS.toNanos(MIN_WRITE_COST)
            session.history.flushCycleNow()
            session.history.writes.get() shouldBe 6L
            session.fileOf(directory, strangers[4]).exists() shouldBe true
            session.close()
            session.history.writes.get() shouldBe 41L
        }

        test("deferred conversations are written later without any further change") {
            val directory = newDirectory()
            val session =
                open(
                    directory,
                    DualKeyIdentity.generate(),
                    flushDelay = Duration.ofMillis(20),
                    writeBudget =
                        DmHistoryWriteBudget(
                            unsolicitedBytesPerSecond = 1024L * 1024,
                            unsolicitedBurstBytes = 2 * MIN_WRITE_COST,
                        ),
                )
            repeat(20) { session.store.inbound(newPeer(), DmContent("hi"), 1) }
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30)
            while (session.history.writes.get() < 20 && System.nanoTime() < deadline) Thread.sleep(20)
            session.history.writes.get() shouldBe 20L
            session.close()
        }

        test("a failed write is retried and nothing sensitive is logged") {
            assumeTrue(posix)
            val directory = newDirectory()
            val identity = DualKeyIdentity.generate()
            val peer = newPeer()
            val appender = ListAppender<ILoggingEvent>().also { it.start() }
            val packageLogger = LoggerFactory.getLogger("net.lapisphilosophorum.lapisnet.dm") as Logger
            packageLogger.addAppender(appender)
            try {
                val session = open(directory, identity, flushDelay = Duration.ofMillis(10))
                session.store.out(peer, "first")
                session.history.flushNow()
                Files.setPosixFilePermissions(directory, PosixFilePermissions.fromString("r-x------"))
                val attachment =
                    DmAttachmentRef(testCid(3), "private-name.pdf", "text/plain", 1, ByteArray(32))
                session.store.recordOutbound(peer, DmContent("private body", listOf(attachment)), DmDeliveryState.SENT)
                session.history.flushNow()
                session.history.writeFailures.get() shouldBeGreaterThanOrEqual 1
                session.history.writeFailures.get() shouldBeLessThanOrEqual 100
                Files.setPosixFilePermissions(directory, PosixFilePermissions.fromString("rwx------"))
                session.history.flushNow()
                val file = session.fileOf(directory, peer)
                val tag = hex(session.history.tagFor(peer))
                session.close()

                val again = open(directory, identity)
                again.store.bodies(peer) shouldBe listOf("first", "private body")
                again.close()

                // tamper and foreign scenarios, too
                Files.write(file, byteArrayOf(1))
                open(directory, identity).close()
                open(directory, DualKeyIdentity.generate()).close()

                appender.list.isEmpty() shouldBe false
                for (event in appender.list) {
                    val text = event.formattedMessage + (event.throwableProxy?.message ?: "")
                    for (secret in listOf("private", tag, hex(peer.bytes), peer.fingerprint(), directory.toString())) {
                        text shouldNotContain secret
                    }
                }
            } finally {
                packageLogger.detachAppender(appender)
            }
        }
    })

private fun probeTag(
    peer: Secp256k1PublicKey,
    tag: ByteArray,
): (Secp256k1PublicKey) -> ByteArray = { if (it == peer) tag else ByteArray(32) }
