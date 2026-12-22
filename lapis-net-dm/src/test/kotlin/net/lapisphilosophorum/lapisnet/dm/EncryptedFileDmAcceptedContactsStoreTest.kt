package net.lapisphilosophorum.lapisnet.dm

import ch.qos.logback.classic.Logger
import ch.qos.logback.classic.spi.ILoggingEvent
import ch.qos.logback.core.read.ListAppender
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.longs.shouldBeGreaterThan
import io.kotest.matchers.longs.shouldBeGreaterThanOrEqual
import io.kotest.matchers.longs.shouldBeLessThan
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.string.shouldNotContain
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
import net.lapisphilosophorum.lapisnet.storage.atrest.AtRestAead
import net.lapisphilosophorum.lapisnet.storage.atrest.AtRestKeys
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.slf4j.LoggerFactory
import java.io.RandomAccessFile
import java.nio.file.FileSystems
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Duration
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread
import kotlin.io.path.exists
import kotlin.io.path.listDirectoryEntries
import kotlin.io.path.name
import kotlin.system.measureTimeMillis

private val posix = "posix" in FileSystems.getDefault().supportedFileAttributeViews()
private val NEVER = Duration.ofDays(1)

private fun newKey(): Secp256k1PublicKey = Secp256k1KeyPair.generate().publicKey

private fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }

private fun newDirectory(): Path = Files.createTempDirectory("dm-contacts").resolve("dm-accepted-contacts")

private fun contentsOf(directory: Path): Map<String, List<Byte>> =
    directory.listDirectoryEntries().associate { it.name to Files.readAllBytes(it).toList() }

/** Delayed tasks only run when the test says so; `submit` still runs on the pool. */
private class ContactsManualExecutor : ScheduledThreadPoolExecutor(1) {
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

private class ContactsSession(
    val contacts: DmAcceptedContacts,
    val store: EncryptedFileDmAcceptedContactsStore,
    val result: EncryptedFileDmAcceptedContactsStore.LoadResult,
) {
    fun close() = store.close()
}

private fun open(
    directory: Path,
    identity: DualKeyIdentity,
    maxTracked: Int = DmAcceptedContacts.MAX_TRACKED_ACCEPTED_CONTACTS,
    flushDelay: Duration = NEVER,
    urgentFlushDelay: Duration = NEVER,
    executor: ScheduledExecutorService? = null,
    budget: DmAcceptedContactsWriteBudget = DmAcceptedContactsWriteBudget(),
    random: SecureRandom = SecureRandom(),
): ContactsSession {
    val contacts = DmAcceptedContacts(maxTracked)
    val store =
        EncryptedFileDmAcceptedContactsStore(
            directory,
            identity,
            maxTracked,
            flushDelay,
            urgentFlushDelay,
            random,
            executor,
            budget,
        )
    val result = store.load()
    if (result is EncryptedFileDmAcceptedContactsStore.LoadResult.Loaded) contacts.restore(result.contacts)
    store.bind(contacts)
    return ContactsSession(contacts, store, result)
}

private fun written(
    directory: Path,
    identity: DualKeyIdentity,
    peers: List<Secp256k1PublicKey>,
): ByteArray {
    val session = open(directory, identity)
    peers.forEach(session.contacts::accept)
    session.store.flushNow()
    session.close()
    return Files.readAllBytes(directory.resolve("contacts.bin"))
}

private fun asideOf(directory: Path) = directory.resolve("contacts.bin.unreadable")

class EncryptedFileDmAcceptedContactsStoreTest :
    FunSpec({
        test("accepted contacts and their recency order survive a restart; permissions are owner-only") {
            val directory = newDirectory()
            val identity = DualKeyIdentity.generate()
            val (a, b, c) = List(3) { newKey() }
            val first = open(directory, identity)
            first.result.let { (it as EncryptedFileDmAcceptedContactsStore.LoadResult.Loaded).contacts } shouldBe
                emptyList()
            listOf(a, b, c).forEach(first.contacts::accept)
            first.contacts.isAccepted(a) shouldBe true
            first.close()
            if (posix) {
                Files.getPosixFilePermissions(directory.resolve("contacts.bin")) shouldBe
                    PosixFilePermissions.fromString("rw-------")
                Files.getPosixFilePermissions(directory) shouldBe PosixFilePermissions.fromString("rwx------")
            }

            val second = open(directory, identity)
            second.contacts.snapshot() shouldBe listOf(b, c, a)
            second.contacts.isAccepted(b) shouldBe true
            second.close()
        }

        test("every authenticated part of the file is protected: a flipped byte means no contacts, file set aside") {
            val identity = DualKeyIdentity.generate()
            val reference = written(newDirectory(), identity, List(3) { newKey() })
            val segments = mapOf("magic" to 0, "nonce" to 6, "ciphertext" to 20, "tag" to reference.size - 1)
            for ((name, offset) in segments) {
                val directory = newDirectory()
                written(directory, identity, List(3) { newKey() })
                val file = directory.resolve("contacts.bin")
                val tampered = Files.readAllBytes(file).also { it[offset] = (it[offset].toInt() xor 0x01).toByte() }
                Files.write(file, tampered)

                val session = open(directory, identity)
                withClue(name) {
                    session.contacts.snapshot() shouldBe emptyList()
                    (session.result as EncryptedFileDmAcceptedContactsStore.LoadResult.Loaded).setAside shouldBe true
                    file.exists() shouldBe false
                    Files.readAllBytes(asideOf(directory)).toList() shouldBe tampered.toList()
                }
                // a later accept writes a new file next to the preserved one
                session.contacts.accept(newKey())
                session.store.flushNow()
                session.close()
                Files.readAllBytes(asideOf(directory)).toList() shouldBe tampered.toList()
                file.exists() shouldBe true
            }
        }

        test("a truncated and an empty file are set aside") {
            val identity = DualKeyIdentity.generate()
            for (cut in listOf(10, 0)) {
                val directory = newDirectory()
                val original = written(directory, identity, List(2) { newKey() })
                Files.write(directory.resolve("contacts.bin"), original.copyOf(cut))
                val session = open(directory, identity)
                session.contacts.snapshot() shouldBe emptyList()
                asideOf(directory).exists() shouldBe true
                session.close()
            }
        }

        test("a file that is authentic but malformed inside is set aside") {
            val identity = DualKeyIdentity.generate()
            val directory = newDirectory()
            val helper = open(newDirectory(), identity)
            val key = newKey()
            val sealed = helper.store.seal(DmAcceptedContactsFileCodec.encodePlain(listOf(key, key)))
            helper.close()
            Files.createDirectories(directory)
            Files.write(directory.resolve("contacts.bin"), sealed)
            val session = open(directory, identity)
            session.contacts.snapshot() shouldBe emptyList()
            asideOf(directory).exists() shouldBe true
            session.close()
        }

        test("the contacts file of another identity yields no contacts and is set aside") {
            val owner = DualKeyIdentity.generate()
            val other = DualKeyIdentity.generate()
            val ownerDirectory = newDirectory()
            val foreignBytes = written(ownerDirectory, owner, List(3) { newKey() })

            val otherDirectory = newDirectory()
            written(otherDirectory, other, listOf(newKey()))
            Files.write(otherDirectory.resolve("contacts.bin"), foreignBytes)
            val session = open(otherDirectory, other)
            session.contacts.snapshot() shouldBe emptyList()
            Files.readAllBytes(asideOf(otherDirectory)).toList() shouldBe foreignBytes.toList()
            session.close()
        }

        test("a whole directory of another identity is not touched, not even by later accepts") {
            val owner = DualKeyIdentity.generate()
            val directory = newDirectory()
            written(directory, owner, List(3) { newKey() })
            val before = contentsOf(directory)

            val session = open(directory, DualKeyIdentity.generate())
            session.result shouldBe EncryptedFileDmAcceptedContactsStore.LoadResult.NotPersisted
            session.contacts.snapshot() shouldBe emptyList()
            session.contacts.accept(newKey())
            session.store.flushNow()
            session.close()
            contentsOf(directory) shouldBe before
        }

        test("files sealed with the DM history key or with a foreign AAD are rejected") {
            val identity = DualKeyIdentity.generate()
            val ownerHash =
                MessageDigest.getInstance("SHA-256").digest(identity.secp256k1KeyPair.publicKey.bytes)
            val plain = DmAcceptedContactsFileCodec.encodePlain(listOf(newKey()))
            val cases =
                mapOf(
                    "history key" to ("LapisNet:dm-history:aead:v1" to "contacts"),
                    "mail key" to ("LapisNet:mail:aead:v1" to "contacts"),
                    "own key, other AAD" to ("LapisNet:dm-accepted-contacts:aead:v1" to "dm-history"),
                )
            for ((name, case) in cases) {
                val (info, suffix) = case
                val ikm = identity.secp256k1KeyPair.privateKey.bytes
                val aead = AtRestAead(AtRestKeys.hkdf(ikm, info.toByteArray()), SecureRandom())
                ikm.fill(0)
                val aad = "LNAC".toByteArray() + byteArrayOf(1) + ownerHash + suffix.toByteArray()
                val sealed = aead.seal("LNAC".toByteArray(), 1, aad, plain)
                aead.close()
                val directory = newDirectory()
                Files.createDirectories(directory)
                Files.write(directory.resolve("contacts.bin"), sealed)
                val session = open(directory, identity)
                withClue(name) {
                    session.contacts.snapshot() shouldBe emptyList()
                    asideOf(directory).exists() shouldBe true
                }
                session.close()
            }
        }

        test("a file of a newer format is never overwritten; contacts stay in memory") {
            val identity = DualKeyIdentity.generate()
            val directory = newDirectory()
            written(directory, identity, List(2) { newKey() })
            val file = directory.resolve("contacts.bin")
            Files.write(file, Files.readAllBytes(file).also { it[4] = 2 })
            val before = contentsOf(directory)

            val session = open(directory, identity)
            session.result shouldBe EncryptedFileDmAcceptedContactsStore.LoadResult.NotPersisted
            val peer = newKey()
            session.contacts.accept(peer)
            session.store.flushNow()
            session.contacts.isAccepted(peer) shouldBe true
            session.close()
            contentsOf(directory) shouldBe before
        }

        test("a symbolic link and a directory in place of the file are left alone") {
            assumeTrue(posix)
            val identity = DualKeyIdentity.generate()
            val linked = newDirectory()
            Files.createDirectories(linked)
            val target =
                Files
                    .createTempFile(
                        "dm-contacts-target",
                        ".bin",
                    ).also { Files.write(it, byteArrayOf(1, 2, 3)) }
            Files.createSymbolicLink(linked.resolve("contacts.bin"), target)
            val first = open(linked, identity)
            first.contacts.accept(newKey())
            first.store.flushNow()
            first.close()
            Files.isSymbolicLink(linked.resolve("contacts.bin")) shouldBe true
            Files.readAllBytes(target).toList() shouldBe listOf<Byte>(1, 2, 3)

            val blockedDirectory = newDirectory()
            Files.createDirectories(blockedDirectory.resolve("contacts.bin"))
            val second = open(blockedDirectory, identity)
            second.contacts.accept(newKey())
            second.store.flushNow()
            second.close()
            Files.isDirectory(blockedDirectory.resolve("contacts.bin")) shouldBe true
            blockedDirectory.listDirectoryEntries().map { it.name } shouldBe listOf("contacts.bin")
        }

        test("an oversized file is set aside") {
            val identity = DualKeyIdentity.generate()
            val directory = newDirectory()
            Files.createDirectories(directory)
            RandomAccessFile(directory.resolve("contacts.bin").toFile(), "rw").use { it.setLength(1L shl 20) }
            val session = open(directory, identity, maxTracked = 4)
            session.contacts.snapshot() shouldBe emptyList()
            asideOf(directory).exists() shouldBe true
            session.close()
        }

        test("a file with more entries than this node's cap is set aside as a whole") {
            val identity = DualKeyIdentity.generate()
            val directory = newDirectory()
            val big = open(directory, identity, maxTracked = 10)
            repeat(10) { big.contacts.accept(newKey()) }
            big.store.flushNow()
            big.close()
            val small = open(directory, identity, maxTracked = 4)
            small.contacts.snapshot() shouldBe emptyList()
            asideOf(directory).exists() shouldBe true
            small.close()
        }

        test("a file that cannot be read is not overwritten") {
            assumeTrue(posix)
            val identity = DualKeyIdentity.generate()
            val directory = newDirectory()
            written(directory, identity, List(2) { newKey() })
            val file = directory.resolve("contacts.bin")
            val before = Files.readAllBytes(file).toList()
            Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("---------"))
            try {
                assumeTrue(!Files.isReadable(file))
                val session = open(directory, identity)
                session.result shouldBe EncryptedFileDmAcceptedContactsStore.LoadResult.NotPersisted
                session.contacts.accept(newKey())
                session.store.flushNow()
                session.close()
            } finally {
                Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------"))
            }
            Files.readAllBytes(file).toList() shouldBe before
        }

        test("a removal is persisted, also of the last contact (an empty file, not a missing one)") {
            val identity = DualKeyIdentity.generate()
            val directory = newDirectory()
            val (a, b) = List(2) { newKey() }
            val first = open(directory, identity)
            first.contacts.accept(a)
            first.contacts.accept(b)
            first.store.flushNow()
            first.contacts.remove(a) shouldBe true
            first.close()
            open(directory, identity).also {
                it.contacts.snapshot() shouldBe listOf(b)
                it.contacts.remove(b)
                it.store.flushNow()
                it.close()
            }
            directory.resolve("contacts.bin").exists() shouldBe true
            val last = open(directory, identity)
            (last.result as EncryptedFileDmAcceptedContactsStore.LoadResult.Loaded).setAside shouldBe false
            last.contacts.snapshot() shouldBe emptyList()
            last.close()
        }

        test("a removal in the middle of many contacts: every other one stays, in order; the removed key is gone") {
            val identity = DualKeyIdentity.generate()
            val directory = newDirectory()
            val peers = List(20) { newKey() }
            val removed = peers[7]
            val first = open(directory, identity)
            peers.forEach(first.contacts::accept)
            first.store.flushNow()
            first.contacts.remove(removed) shouldBe true
            first.close()

            val second = open(directory, identity)
            second.contacts.isAccepted(removed) shouldBe false
            second.contacts.snapshot() shouldBe peers - removed
            second.close()

            // The key bytes are in neither the sealed nor the decrypted file: the whole snapshot was rewritten.
            val raw = Files.readAllBytes(directory.resolve("contacts.bin"))

            fun containsBytes(
                haystack: ByteArray,
                needle: ByteArray,
            ) = (0..haystack.size - needle.size).any { i -> needle.indices.all { haystack[i + it] == needle[it] } }
            containsBytes(raw, removed.bytes) shouldBe false
            containsBytes(raw, peers[0].bytes) shouldBe false // sealed, not plain
            val ownerHash = MessageDigest.getInstance("SHA-256").digest(identity.secp256k1KeyPair.publicKey.bytes)
            val ikm = identity.secp256k1KeyPair.privateKey.bytes
            val aead =
                AtRestAead(AtRestKeys.hkdf(ikm, "LapisNet:dm-accepted-contacts:aead:v1".toByteArray()), SecureRandom())
            ikm.fill(0)
            val aad = "LNAC".toByteArray() + byteArrayOf(1) + ownerHash + "contacts".toByteArray()
            val plain = aead.open(raw, 4 + 1 + AtRestAead.NONCE_LENGTH, aad)!!
            aead.close()
            plain.size shouldBe DmAcceptedContactsFileCodec.encodePlain(peers - removed).size
            containsBytes(plain, removed.bytes) shouldBe false
            containsBytes(plain, peers[0].bytes) shouldBe true
        }

        test(
            "a removal that cannot be written leaves the old file readable; the retry writes it once the disk is back",
        ) {
            assumeTrue(posix)
            val directory = newDirectory()
            val identity = DualKeyIdentity.generate()
            val peers = List(4) { newKey() }
            val removed = peers[1]
            try {
                val session = open(directory, identity)
                peers.forEach(session.contacts::accept)
                session.store.flushNow()
                Files.setPosixFilePermissions(directory, PosixFilePermissions.fromString("r-x------"))
                assumeTrue(!Files.isWritable(directory))
                session.contacts.remove(removed) shouldBe true
                repeat(2) { session.store.flushNow() }
                session.store.writeFailures.get() shouldBeGreaterThanOrEqual 1L
                // The documented limit: until a write succeeds, a restart brings the removed contact back.
                val stale = open(directory, identity)
                stale.contacts.snapshot() shouldBe peers
                stale.close()
                Files.setPosixFilePermissions(directory, PosixFilePermissions.fromString("rwx------"))
                session.store.flushNow()
                session.close()
                val again = open(directory, identity)
                again.contacts.snapshot() shouldBe peers - removed
                again.close()
            } finally {
                runCatching {
                    Files.setPosixFilePermissions(directory, PosixFilePermissions.fromString("rwx------"))
                }
            }
        }

        test("a removal reaches the disk after the urgent delay, without close") {
            val identity = DualKeyIdentity.generate()
            val directory = newDirectory()
            val session = open(directory, identity, urgentFlushDelay = Duration.ofMillis(50))
            val (a, b) = List(2) { newKey() }
            session.contacts.accept(a)
            session.contacts.accept(b)
            session.store.flushNow()
            val writesBefore = session.store.writes.get()
            session.contacts.remove(a)
            val deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos()
            while (session.store.writes.get() == writesBefore && System.nanoTime() < deadline) Thread.sleep(20)
            session.store.writes.get() shouldBeGreaterThan writesBefore
            val reader = open(directory, identity)
            reader.contacts.snapshot() shouldBe listOf(b)
            reader.close()
            session.close()
        }

        test("an addition is written by the delayed flush, the recency order alone is not") {
            val identity = DualKeyIdentity.generate()
            val directory = newDirectory()
            val executor = ContactsManualExecutor()
            val session = open(directory, identity, executor = executor)
            val (a, b) = List(2) { newKey() }
            session.contacts.accept(a)
            session.contacts.accept(b)
            executor.runPending()
            session.store.writes.get() shouldBe 1L
            session.contacts.isAccepted(a) shouldBe true
            session.contacts.accept(b)
            executor.runPending()
            session.store.flushCycleNow()
            session.store.writes.get() shouldBe 1L
            session.close()
            session.store.writes.get() shouldBe 2L
            open(directory, identity).also {
                it.contacts.snapshot() shouldBe listOf(a, b)
                it.close()
            }
        }

        test("evicted contacts stay gone") {
            val identity = DualKeyIdentity.generate()
            val directory = newDirectory()
            val peers = List(5) { newKey() }
            val first = open(directory, identity, maxTracked = 3)
            peers.forEach(first.contacts::accept)
            first.close()
            val second = open(directory, identity, maxTracked = 3)
            second.contacts.snapshot() shouldBe peers.takeLast(3)
            second.close()
        }

        test("looking up unknown peers never writes and never adds") {
            val session = open(newDirectory(), DualKeyIdentity.generate())
            val known = newKey().also(session.contacts::accept)
            session.store.flushNow()
            val writes = session.store.writes.get()
            repeat(50_000) { session.contacts.isAccepted(newKey().let { k -> if (it % 1000 == 0) known else k }) }
            session.store.flushCycleNow()
            session.store.writes.get() shouldBe writes
            session.contacts.snapshot() shouldBe listOf(known)
            session.close()
        }

        test("accepting the same peer a million times costs at most one write") {
            val session = open(newDirectory(), DualKeyIdentity.generate())
            val peer = newKey()
            repeat(1_000_000) { session.contacts.accept(peer) }
            session.store.flushCycleNow()
            session.store.writes.get() shouldBe 1L
            session.close()
        }

        test("a flood of new contacts is limited by the budget, and the newest 4096 survive") {
            val identity = DualKeyIdentity.generate()
            val directory = newDirectory()
            var now = 0L
            val session = open(directory, identity)
            session.store.nanoTime = { now }
            repeat(200) {
                repeat(100) { session.contacts.accept(newKey()) }
                session.store.flushCycleNow()
            }
            session.store.writes.get() shouldBeGreaterThan 0L
            session.store.writes.get() shouldBeLessThan 60L
            now += Duration.ofHours(1).toNanos()
            val expected = session.contacts.snapshot()
            session.close()
            expected.size shouldBe 4096
            val again = open(directory, identity)
            again.contacts.snapshot() shouldBe expected
            again.close()
        }

        test("accept and remove do not wait for a write that is stuck") {
            val session = open(newDirectory(), DualKeyIdentity.generate())
            session.contacts.accept(newKey())
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            session.store.writeHook = {
                entered.countDown()
                release.await(30, TimeUnit.SECONDS)
            }
            val writer = thread { session.store.flushNow() }
            entered.await(10, TimeUnit.SECONDS) shouldBe true
            val elapsed =
                measureTimeMillis {
                    repeat(100) {
                        val peer = newKey()
                        session.contacts.accept(peer)
                        session.contacts.remove(peer)
                    }
                }
            elapsed shouldBeLessThan 1_000L
            release.countDown()
            writer.join(10_000)
            session.close()
        }

        test("concurrent accept, remove and lookups with running flushes leave the persisted set equal to memory") {
            val identity = DualKeyIdentity.generate()
            val directory = newDirectory()
            val session = open(directory, identity, maxTracked = 64)
            val pool = List(200) { newKey() }
            val running = AtomicBoolean(true)
            val failure =
                java.util.concurrent.atomic
                    .AtomicReference<Throwable?>()
            val flusher =
                thread {
                    try {
                        while (running.get()) session.store.flushCycleNow()
                    } catch (e: Throwable) {
                        failure.set(e)
                    }
                }
            val workers =
                List(8) { n ->
                    thread {
                        try {
                            val random = java.util.Random(n.toLong())
                            repeat(3_000) {
                                val peer = pool[random.nextInt(pool.size)]
                                when (random.nextInt(3)) {
                                    0 -> session.contacts.accept(peer)
                                    1 -> session.contacts.remove(peer)
                                    else -> session.contacts.isAccepted(peer)
                                }
                            }
                        } catch (e: Throwable) {
                            failure.set(e)
                        }
                    }
                }
            workers.forEach { it.join() }
            running.set(false)
            flusher.join()
            failure.get() shouldBe null
            val expected = session.contacts.snapshot()
            session.close()
            val again = open(directory, identity, maxTracked = 64)
            again.contacts.snapshot() shouldBe expected
            again.close()
        }

        test("a failing write is retried, warned about once, and succeeds when the disk is back") {
            assumeTrue(posix)
            val directory = newDirectory()
            val identity = DualKeyIdentity.generate()
            val appender = ListAppender<ILoggingEvent>().also { it.start() }
            val packageLogger = LoggerFactory.getLogger("net.lapisphilosophorum.lapisnet.dm") as Logger
            packageLogger.addAppender(appender)
            try {
                val session = open(directory, identity)
                session.contacts.accept(newKey())
                session.store.flushNow()
                Files.setPosixFilePermissions(directory, PosixFilePermissions.fromString("r-x------"))
                assumeTrue(!Files.isWritable(directory))
                val added = newKey()
                session.contacts.accept(added)
                repeat(3) { session.store.flushNow() }
                session.store.writeFailures.get() shouldBeGreaterThanOrEqual 1L
                appender.list.count { "could not be written" in it.formattedMessage } shouldBe 1
                Files.setPosixFilePermissions(directory, PosixFilePermissions.fromString("rwx------"))
                session.store.flushNow()
                session.close()
                val again = open(directory, identity)
                again.contacts.isAccepted(added) shouldBe true
                again.close()
            } finally {
                packageLogger.detachAppender(appender)
                runCatching {
                    Files.setPosixFilePermissions(directory, PosixFilePermissions.fromString("rwx------"))
                }
            }
        }

        test("close is idempotent, and changes after close are neither written nor an error") {
            val directory = newDirectory()
            val identity = DualKeyIdentity.generate()
            val session = open(directory, identity)
            session.contacts.accept(newKey())
            session.close()
            session.close()
            val writes = session.store.writes.get()
            session.contacts.accept(newKey())
            session.contacts.remove(session.contacts.snapshot().first())
            session.store.writes.get() shouldBe writes
            open(directory, identity).also {
                it.contacts.snapshot().size shouldBe 1
                it.close()
            }
        }

        test("nothing in the logs or in toString reveals keys, fingerprints or paths") {
            assumeTrue(posix)
            val directory = newDirectory()
            val identity = DualKeyIdentity.generate()
            val appender = ListAppender<ILoggingEvent>().also { it.start() }
            val packageLogger = LoggerFactory.getLogger("net.lapisphilosophorum.lapisnet.dm") as Logger
            packageLogger.addAppender(appender)
            val keys = List(3) { newKey() }
            try {
                val first = open(directory, identity)
                keys.forEach(first.contacts::accept)
                first.store.flushNow()
                first.close()
                val file = directory.resolve("contacts.bin")
                Files.write(file, Files.readAllBytes(file).also { it[20] = (it[20].toInt() xor 1).toByte() })
                val second = open(directory, identity)
                second.contacts.accept(keys[0])
                Files.setPosixFilePermissions(directory, PosixFilePermissions.fromString("r-x------"))
                second.store.flushNow()
                Files.setPosixFilePermissions(directory, PosixFilePermissions.fromString("rwx------"))
                second.store.toString() shouldBe "EncryptedFileDmAcceptedContactsStore(REDACTED)"
                second.close()
                val foreign = open(directory, DualKeyIdentity.generate())
                foreign.close()
            } finally {
                packageLogger.detachAppender(appender)
                runCatching {
                    Files.setPosixFilePermissions(directory, PosixFilePermissions.fromString("rwx------"))
                }
            }
            val logged = appender.list.map { it.formattedMessage + (it.throwableProxy?.message ?: "") }
            (logged.size > 0) shouldBe true
            for (message in logged) {
                for (key in keys) {
                    message shouldNotContain hex(key.bytes)
                    message shouldNotContain key.fingerprint()
                }
                message shouldNotContain directory.toString()
                message shouldNotContain directory.parent.name
            }
        }

        test("golden layout: magic, version, nonce and length of both files") {
            val directory = newDirectory()
            val zeros =
                object : SecureRandom() {
                    override fun nextBytes(bytes: ByteArray) = bytes.fill(0)
                }
            val session = open(directory, DualKeyIdentity.generate(), random = zeros)
            repeat(2) { session.contacts.accept(newKey()) }
            session.store.flushNow()
            session.close()
            val contacts = Files.readAllBytes(directory.resolve("contacts.bin"))
            String(contacts, 0, 4, Charsets.US_ASCII) shouldBe "LNAC"
            contacts[4] shouldBe 1.toByte()
            contacts.copyOfRange(5, 17).toList() shouldBe List(12) { 0.toByte() }
            contacts.size shouldBe 5 + 12 + (4 + 2 * 33) + 16
            val owner = Files.readAllBytes(directory.resolve("owner.bin"))
            String(owner, 0, 4, Charsets.US_ASCII) shouldBe "LNAO"
            owner[4] shouldBe 1.toByte()
            (contacts.toList() == owner.toList()) shouldBe false
            directory.listDirectoryEntries().map { it.name }.sorted() shouldBe listOf("contacts.bin", "owner.bin")
        }

        test("a foreign file appearing while running is examined before it is replaced") {
            val identity = DualKeyIdentity.generate()
            val directory = newDirectory()
            val session = open(directory, identity)
            Files.createDirectories(directory)
            val foreign = byteArrayOf(9, 9, 9)
            Files.write(directory.resolve("contacts.bin"), foreign)
            session.contacts.accept(newKey())
            session.store.flushNow()
            session.close()
            Files.readAllBytes(asideOf(directory)).toList() shouldBe foreign.toList()
            directory.resolve("contacts.bin").exists() shouldBe true
            (session.store.setAside.get() shouldNotBe 0L)
        }
    })

private inline fun <T> withClue(
    clue: String,
    block: () -> T,
): T = io.kotest.assertions.withClue(clue, block)
