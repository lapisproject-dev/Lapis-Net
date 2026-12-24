package net.lapisphilosophorum.lapisnet.storage.atrest

import ch.qos.logback.classic.Level
import ch.qos.logback.classic.Logger
import ch.qos.logback.classic.spi.ILoggingEvent
import ch.qos.logback.core.read.ListAppender
import io.ipfs.cid.Cid
import io.ipfs.multihash.Multihash
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.booleans.shouldBeFalse
import io.kotest.matchers.booleans.shouldBeTrue
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldNotContain
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.storage.NabuStorageException
import org.peergos.blockstore.FileBlockstore
import org.slf4j.LoggerFactory
import java.nio.file.FileSystems
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import java.util.concurrent.CompletionException
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.time.Duration.Companion.seconds

private val posix = "posix" in FileSystems.getDefault().supportedFileAttributeViews()
private val RAW = Cid.Codec.Raw

class EncryptedFileBlockstoreTest :
    FunSpec({
        val identity = DualKeyIdentity.generate()

        test("put then get round-trips; the file is ciphertext, the CID is the one over the plaintext").config(
            timeout = 60.seconds,
        ) {
            val root = newBlockstoreRoot()
            encryptedStore(root, identity).use { store ->
                val plain = "SECRET-MARKER mail body with an attachment key".toByteArray()
                val cid = store.put(plain, RAW).get()
                cid shouldBe Cid(1, RAW, Multihash.Type.sha2_256, sha256(plain))
                cid shouldBe FileBlockstore(newBlockstoreRoot()).put(plain, RAW).get()
                store.get(cid).get().get() shouldBe plain
                store.has(cid).get().shouldBeTrue()
                store.hasAny(cid.bareMultihash()).get().shouldBeTrue()
                store.refs(false).get() shouldContainExactly listOf(cid)

                val raw = Files.readAllBytes(blockFile(root, cid))
                raw.copyOfRange(0, 5) shouldBe "LNBK".toByteArray() + byteArrayOf(1)
                raw.size shouldBe plain.size + 17 + 16
                containsSubsequence(raw, "SECRET-MARKER".toByteArray()).shouldBeFalse()
            }
        }

        test("two stores seal the same block with different nonces") {
            val a = newBlockstoreRoot()
            val b = newBlockstoreRoot()
            val plain = ByteArray(100) { it.toByte() }
            val cid =
                encryptedStore(a, identity).use { it.put(plain, RAW).get() }
            encryptedStore(b, identity).use { it.put(plain, RAW).get() }
            val fileA = Files.readAllBytes(blockFile(a, cid))
            val fileB = Files.readAllBytes(blockFile(b, cid))
            fileA.copyOfRange(5, 17).contentEquals(fileB.copyOfRange(5, 17)).shouldBeFalse()
        }

        test("absent block: get is empty, has is false, rm is false").config(timeout = 60.seconds) {
            encryptedStore(newBlockstoreRoot(), identity).use { store ->
                val cid = Cid(1, RAW, Multihash.Type.sha2_256, sha256("nothing".toByteArray()))
                store
                    .get(cid)
                    .get()
                    .isPresent
                    .shouldBeFalse()
                store.has(cid).get().shouldBeFalse()
                store.rm(cid).get().shouldBeFalse()
                store.bloomAdd(cid).get().shouldBeFalse()
                shouldThrow<IllegalStateException> { store.getBlockMetadata(cid) }
            }
        }

        test("the file name carries the codec like Nabu's: another codec finds nothing, hasAny looks under all") {
            encryptedStore(newBlockstoreRoot(), identity).use { store ->
                val plain = "same bytes".toByteArray()
                val cid = store.put(plain, RAW).get()
                val other = Cid(1, Cid.Codec.DagCbor, Multihash.Type.sha2_256, cid.hash)
                store
                    .get(other)
                    .get()
                    .isPresent
                    .shouldBeFalse()
                store.has(other).get().shouldBeFalse()
                store.hasAny(cid.bareMultihash()).get().shouldBeTrue()
            }
        }

        test("a flipped byte in magic, nonce, ciphertext or tag, or a truncation: empty, counted, set aside").config(
            timeout = 60.seconds,
        ) {
            val plain = ByteArray(64) { (it * 3).toByte() }
            val sealedSize = plain.size + 17 + 16
            // magic, nonce, ciphertext, tag
            for (position in listOf(0, 5, 17, sealedSize - 1)) {
                val root = newBlockstoreRoot()
                encryptedStore(root, identity).use { store ->
                    val cid = store.put(plain, RAW).get()
                    val file = blockFile(root, cid)
                    val bytes = Files.readAllBytes(file)
                    bytes[position] = (bytes[position].toInt() xor 1).toByte()
                    Files.write(file, bytes)
                    store
                        .get(cid)
                        .get()
                        .isPresent
                        .shouldBeFalse()
                    store.unreadable.get() shouldBe 1L
                    Files.exists(file).shouldBeFalse()
                    Files.exists(file.resolveSibling(file.fileName.toString() + ".unreadable")).shouldBeTrue()
                    store.has(cid).get().shouldBeFalse()
                    store.refs(false).get() shouldBe emptyList()
                }
            }
            val root = newBlockstoreRoot()
            encryptedStore(root, identity).use { store ->
                val cid = store.put(plain, RAW).get()
                val file = blockFile(root, cid)
                Files.write(file, Files.readAllBytes(file).copyOf(30))
                store
                    .get(cid)
                    .get()
                    .isPresent
                    .shouldBeFalse()
                store.unreadable.get() shouldBe 1L
                store.has(cid).get().shouldBeFalse()
            }
        }

        test("a block put again after its file was set aside is stored anew") {
            val root = newBlockstoreRoot()
            encryptedStore(root, identity).use { store ->
                val plain = "again".toByteArray()
                val cid = store.put(plain, RAW).get()
                val file = blockFile(root, cid)
                Files.write(file, ByteArray(40) { 7 })
                store
                    .get(cid)
                    .get()
                    .isPresent
                    .shouldBeFalse()
                store.put(plain, RAW).get() shouldBe cid
                store.get(cid).get().get() shouldBe plain
            }
        }

        test("an unknown format version is neither served nor touched") {
            val root = newBlockstoreRoot()
            encryptedStore(root, identity).use { store ->
                val cid = store.put("future".toByteArray(), RAW).get()
                val file = blockFile(root, cid)
                val bytes = Files.readAllBytes(file)
                bytes[4] = 2
                Files.write(file, bytes)
                store
                    .get(cid)
                    .get()
                    .isPresent
                    .shouldBeFalse()
                Files.readAllBytes(file).toList() shouldBe bytes.toList()
                store.unreadable.get() shouldBe 1L
            }
        }

        test("a file copied onto the path of another block does not authenticate").config(timeout = 60.seconds) {
            val root = newBlockstoreRoot()
            encryptedStore(root, identity).use { store ->
                val cidA = store.put("attachment A".toByteArray(), RAW).get()
                val cidB = store.put("attachment B".toByteArray(), RAW).get()
                val fileB = blockFile(root, cidB)
                Files.copy(blockFile(root, cidA), fileB, java.nio.file.StandardCopyOption.REPLACE_EXISTING)
                store
                    .get(cidB)
                    .get()
                    .isPresent
                    .shouldBeFalse()
                store.unreadable.get() shouldBe 1L
                store.get(cidA).get().get() shouldBe "attachment A".toByteArray()
            }
        }

        test("a store of another identity refuses to open the directory; a deleted marker leaves blocks unreadable") {
            val root = newBlockstoreRoot()
            val plain = "mine".toByteArray()
            val cid = encryptedStore(root, identity).use { it.put(plain, RAW).get() }
            val failure = shouldThrow<NabuStorageException> { encryptedStore(root, DualKeyIdentity.generate()) }
            failure.message!! shouldNotContain root.toString()
            // the same identity opens it again
            encryptedStore(root, identity).use { it.get(cid).get().get() shouldBe plain }
            // marker gone: a foreign identity can start, but cannot read
            Files.delete(root.resolve(EncryptedFileBlockstore.OWNER_MARKER_FILE))
            encryptedStore(root, DualKeyIdentity.generate()).use { other ->
                other
                    .get(cid)
                    .get()
                    .isPresent
                    .shouldBeFalse()
                other.unreadable.get() shouldBe 1L
            }
        }

        test("a file of the served store moved into the unserved store does not open").config(timeout = 60.seconds) {
            val served = newBlockstoreRoot()
            val unserved = newBlockstoreRoot()
            val plain = "anonymity block".toByteArray()
            val cid = encryptedStore(served, identity, BlockstoreKind.SERVED).use { it.put(plain, RAW).get() }
            encryptedStore(unserved, identity, BlockstoreKind.UNSERVED).use { store ->
                val target = blockFile(unserved, cid)
                Files.createDirectories(target.parent)
                Files.copy(blockFile(served, cid), target)
                store
                    .get(cid)
                    .get()
                    .isPresent
                    .shouldBeFalse()
                store.unreadable.get() shouldBe 1L
            }
        }

        test("legacy plaintext of Nabu's store is served, and rewritten as ciphertext on put").config(
            timeout = 60.seconds,
        ) {
            val root = newBlockstoreRoot()
            val plain = "LEGACY-MARKER written by Nabu".toByteArray()
            val cid = FileBlockstore(root).put(plain, RAW).get()
            encryptedStore(root, identity).use { store ->
                store.get(cid).get().get() shouldBe plain
                store.legacyReads.get() shouldBe 1L
                Files.readAllBytes(blockFile(root, cid)) shouldBe plain
                store.put(plain, RAW).get() shouldBe cid
                containsSubsequence(Files.readAllBytes(blockFile(root, cid)), "LEGACY-MARKER".toByteArray())
                    .shouldBeFalse()
                store.get(cid).get().get() shouldBe plain
                store.legacyReads.get() shouldBe 1L
            }
        }

        test("migrateLegacy rewrites a legacy file once, and reads stay valid").config(timeout = 60.seconds) {
            val root = newBlockstoreRoot()
            val plain = "to migrate".toByteArray()
            val cid = FileBlockstore(root).put(plain, RAW).get()
            val gone = Cid(1, RAW, Multihash.Type.sha2_256, sha256("never stored".toByteArray()))
            encryptedStore(root, identity).use { store ->
                store.migrateLegacy(cid) shouldBe MigrationOutcome.MIGRATED
                store.migrateLegacy(cid) shouldBe MigrationOutcome.ALREADY_ENCRYPTED
                store.migrateLegacy(gone) shouldBe MigrationOutcome.GONE
                store.migrated.get() shouldBe 1L
                store.get(cid).get().get() shouldBe plain
                store.legacyReads.get() shouldBe 0L
            }
        }

        test("a legacy block whose plaintext begins with the magic is still recognised as legacy") {
            val root = newBlockstoreRoot()
            val plain = "LNBK".toByteArray() + byteArrayOf(1) + ByteArray(40) { 9 }
            val cid = FileBlockstore(root).put(plain, RAW).get()
            encryptedStore(root, identity).use { store ->
                store.get(cid).get().get() shouldBe plain
                store.legacyReads.get() shouldBe 1L
                store.migrateLegacy(cid) shouldBe MigrationOutcome.MIGRATED
                store.get(cid).get().get() shouldBe plain
            }
        }

        test("the largest DM attachment round-trips; a file over the limit is not read").config(timeout = 60.seconds) {
            val root = newBlockstoreRoot()
            encryptedStore(root, identity).use { store ->
                val big = ByteArray(16 * 1024 * 1024 + 64) { (it % 251).toByte() }
                val cid = store.put(big, RAW).get()
                store.get(cid).get().get() shouldBe big
            }
            val small = newBlockstoreRoot()
            encryptedStore(small, identity, maxBlockBytes = 1024).use { store ->
                val cid = store.put(ByteArray(2000) { 1 }, RAW).get()
                store
                    .get(cid)
                    .get()
                    .isPresent
                    .shouldBeFalse()
                store.unreadable.get() shouldBe 1L
            }
        }

        test("concurrent puts of one block leave one file and no temporary leftovers").config(timeout = 60.seconds) {
            val root = newBlockstoreRoot()
            encryptedStore(root, identity).use { store ->
                val plain = ByteArray(5000) { it.toByte() }
                val pool = Executors.newFixedThreadPool(16)
                try {
                    val futures = (0 until 16).map { pool.submit<Cid> { store.put(plain, RAW).get() } }
                    val cids = futures.map { it.get(30, TimeUnit.SECONDS) }
                    cids.toSet().size shouldBe 1
                    val readers = (0 until 16).map { pool.submit<ByteArray> { store.get(cids[0]).get().get() } }
                    readers.forEach { it.get(30, TimeUnit.SECONDS) shouldBe plain }
                } finally {
                    pool.shutdownNow()
                }
                val leftovers =
                    Files.walk(root.resolve("blocks")).use { stream ->
                        stream.filter { Files.isRegularFile(it) }.map { it.fileName.toString() }.toList()
                    }
                leftovers.size shouldBe 1
                leftovers[0].endsWith(".data").shouldBeTrue()
            }
        }

        test("a symbolic link at the place of a block is not followed") {
            val root = newBlockstoreRoot()
            val plain = "linked".toByteArray()
            val cid = Cid(1, RAW, Multihash.Type.sha2_256, sha256(plain))
            encryptedStore(root, identity).use { store ->
                val outside = Files.createTempFile("outside", ".bin")
                Files.write(outside, plain)
                val file = blockFile(root, cid)
                Files.createDirectories(file.parent)
                try {
                    Files.createSymbolicLink(file, outside)
                } catch (_: UnsupportedOperationException) {
                    return@use
                }
                store
                    .get(cid)
                    .get()
                    .isPresent
                    .shouldBeFalse()
                store.has(cid).get().shouldBeFalse()
            }
        }

        test("files are owner-only (0600) and directories 0700").config(timeout = 60.seconds) {
            if (!posix) return@config
            val root = newBlockstoreRoot()
            encryptedStore(root, identity).use { store ->
                val cid = store.put("perm".toByteArray(), RAW).get()
                val file = blockFile(root, cid)
                PosixFilePermissions.toString(Files.getPosixFilePermissions(file)) shouldBe "rw-------"
                PosixFilePermissions.toString(Files.getPosixFilePermissions(file.parent)) shouldBe "rwx------"
                PosixFilePermissions.toString(
                    Files.getPosixFilePermissions(root.resolve(EncryptedFileBlockstore.OWNER_MARKER_FILE)),
                ) shouldBe "rw-------"
            }
        }

        test("stale temporary files are removed at start").config(timeout = 60.seconds) {
            val root = newBlockstoreRoot()
            val cid =
                encryptedStore(root, identity).use { it.put("x".toByteArray(), RAW).get() }
            val stale = blockFile(root, cid).resolveSibling("abc.data.0123456789abcdef.tmp")
            Files.write(stale, byteArrayOf(1))
            encryptedStore(root, identity).close()
            Files.exists(stale).shouldBeFalse()
        }

        test("no log line contains a CID, a path, a key or a payload, at any level").config(timeout = 60.seconds) {
            val appender = ListAppender<ILoggingEvent>().also { it.start() }
            val rootLogger = LoggerFactory.getLogger(Logger.ROOT_LOGGER_NAME) as Logger
            val oldLevel = rootLogger.level
            rootLogger.level = Level.TRACE
            rootLogger.addAppender(appender)
            try {
                val root = newBlockstoreRoot()
                val plain = "LOGGED-PAYLOAD".toByteArray()
                val legacy = FileBlockstore(root).put("legacy payload".toByteArray(), RAW).get()
                encryptedStore(root, identity).use { store ->
                    val cid = store.put(plain, RAW).get()
                    store.get(legacy).get()
                    store.migrateLegacy(legacy)
                    // provoke the warnings: a damaged file, an oversized one
                    Files.write(blockFile(root, cid), ByteArray(60) { 3 })
                    store.get(cid).get()
                    val text =
                        appender.list.joinToString("\n") {
                            it.formattedMessage +
                                (it.throwableProxy?.message ?: "")
                        }
                    text shouldNotContain cid.toString()
                    text shouldNotContain legacy.toString()
                    text shouldNotContain root.toString()
                    text shouldNotContain "LOGGED-PAYLOAD"
                    text shouldNotContain "legacy payload"
                    text shouldContain "does not authenticate"
                }
            } finally {
                rootLogger.detachAppender(appender)
                rootLogger.level = oldLevel
            }
        }

        test("toString is redacted and a closed store refuses every operation").config(timeout = 60.seconds) {
            val root = newBlockstoreRoot()
            val store = encryptedStore(root, identity)
            val cid = store.put("closing".toByteArray(), RAW).get()
            store.toString() shouldBe "EncryptedFileBlockstore(REDACTED)"
            store.close()
            store.close()
            shouldThrow<CompletionException> { store.get(cid).join() }
            shouldThrow<CompletionException> { store.put("more".toByteArray(), RAW).join() }
            shouldThrow<CompletionException> { store.has(cid).join() }
            store.migrateLegacy(cid) shouldBe MigrationOutcome.FAILED
        }

        test("a failed write is an exceptional future without the path").config(timeout = 60.seconds) {
            if (!posix) return@config
            val root = newBlockstoreRoot()
            encryptedStore(root, identity).use { store ->
                val blocks = root.resolve("blocks")
                Files.setPosixFilePermissions(blocks, PosixFilePermissions.fromString("r-x------"))
                try {
                    // shard directories do not exist yet and cannot be created
                    if (Files.isWritable(blocks)) return@use // running as root: cannot provoke it
                    val failure = shouldThrow<CompletionException> { store.put("nowrite".toByteArray(), RAW).join() }
                    failure.cause shouldNotBe null
                    failure.cause!!.message!! shouldNotContain root.toString()
                } finally {
                    Files.setPosixFilePermissions(blocks, PosixFilePermissions.fromString("rwx------"))
                }
            }
        }
    })
