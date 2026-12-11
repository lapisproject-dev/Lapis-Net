package net.lapisphilosophorum.lapisnet.storage

import ch.qos.logback.classic.Logger
import ch.qos.logback.classic.spi.ILoggingEvent
import ch.qos.logback.core.read.ListAppender
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.string.shouldNotContain
import io.kotest.matchers.types.shouldBeInstanceOf
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import org.slf4j.LoggerFactory
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.time.Instant
import java.util.Base64
import java.util.HexFormat

private const val FILE_SIZE = 4 + 1 + 12 + 2 + 256 * 48 + 16

private fun newFile(): Path = Files.createTempDirectory("q18e-store").resolve("onion").resolve(IPNS_HIGH_WATER_FILE)

private fun marks(
    store: IpnsHighWaterStore,
    count: Int,
): List<IpnsMark> {
    val expiry = Instant.now().epochSecond + 3600
    return List(count) { IpnsMark(store.tagFor(IpnsIdentity.generate().peerId), it.toLong(), expiry) }
}

private fun ByteArray.containsSlice(slice: ByteArray): Boolean =
    (0..size - slice.size).any { start -> slice.indices.all { this[start + it] == slice[it] } }

private fun loadedMarks(
    file: Path,
    identity: DualKeyIdentity,
): List<IpnsMark> =
    EncryptedFileIpnsHighWaterStore(file, identity)
        .load()
        .shouldBeInstanceOf<IpnsHighWaterLoad.Loaded>()
        .marks

/** Wave Q18-E: the encrypted file of the IPNS high-water marks. */
class EncryptedFileIpnsHighWaterStoreTest :
    FunSpec({
        val identity = DualKeyIdentity.generate()

        test("roundtrip of 0, 1 and 256 marks keeps the order, and the file size never changes") {
            for (count in listOf(0, 1, 256)) {
                val file = newFile()
                val store = EncryptedFileIpnsHighWaterStore(file, identity)
                store.load() shouldBe IpnsHighWaterLoad.Missing
                val written = marks(store, count)
                store.save(written)
                Files.size(file) shouldBe FILE_SIZE.toLong()
                loadedMarks(file, identity) shouldContainExactly written
            }
        }

        test("every write uses a fresh nonce") {
            val file = newFile()
            val store = EncryptedFileIpnsHighWaterStore(file, identity)
            val written = marks(store, 1)
            store.save(written)
            val first = Files.readAllBytes(file).copyOfRange(5, 17)
            store.save(written)
            Files.readAllBytes(file).copyOfRange(5, 17).contentEquals(first) shouldBe false
        }

        test("the file contains neither names nor tags nor records in clear") {
            val file = newFile()
            val store = EncryptedFileIpnsHighWaterStore(file, identity)
            val publishers = List(3) { IpnsIdentity.generate() }
            val water = RemoteIpnsHighWater(wallClock = Instant::now, store = store)
            val records = publishers.map { it.validated("secret-value".toByteArray(), sequence = 1) }
            records.forEach { water.offer(it) }
            val tags = publishers.map { store.tagFor(it.peerId).bytes }
            val bytes = Files.readAllBytes(file)
            publishers.forEachIndexed { i, p ->
                val needles =
                    listOf(
                        p.peerId.bytes,
                        p.peerId.toBase58().toByteArray(),
                        p.privKey.publicKey().raw(),
                        p.key,
                        records[i].raw.copyOfRange(0, 24),
                        "secret-value".toByteArray(),
                        tags[i],
                    )
                needles.forEach { bytes.containsSlice(it) shouldBe false }
            }
        }

        test("the file is owner only, in an owner-only directory") {
            val file = newFile()
            if ("posix" in file.fileSystem.supportedFileAttributeViews()) {
                val store = EncryptedFileIpnsHighWaterStore(file, identity)
                store.save(marks(store, 1))
                PosixFilePermissions.toString(Files.getPosixFilePermissions(file)) shouldBe "rw-------"
                PosixFilePermissions.toString(Files.getPosixFilePermissions(file.parent)) shouldBe "rwx------"
            }
        }

        test("tampered, truncated, extended and empty files are Invalid and replaced at the next save") {
            val file = newFile()
            val store = EncryptedFileIpnsHighWaterStore(file, identity)
            store.save(marks(store, 2))
            val good = Files.readAllBytes(file)

            fun flipped(at: Int) = good.copyOf().also { it[at] = (it[at].toInt() xor 1).toByte() }
            val damaged =
                listOf(
                    flipped(0),
                    flipped(5),
                    flipped(40),
                    flipped(good.size - 1),
                    good.copyOf(good.size - 1),
                    good.copyOf(good.size + 1),
                    good.copyOf(3),
                    ByteArray(0),
                )
            for (content in damaged) {
                Files.write(file, content)
                val reader = EncryptedFileIpnsHighWaterStore(file, identity)
                reader.load() shouldBe IpnsHighWaterLoad.Invalid
                val replacement = marks(reader, 1)
                reader.save(replacement)
                loadedMarks(file, identity) shouldContainExactly replacement
            }
        }

        test("an unknown version is Foreign and never overwritten, the marks still work in memory") {
            val file = newFile()
            Files.createDirectories(file.parent)
            val content = "LNHW".toByteArray() + byteArrayOf(2) + ByteArray(100) { 7 }
            Files.write(file, content)
            val water =
                RemoteIpnsHighWater(wallClock = Instant::now, store = EncryptedFileIpnsHighWaterStore(file, identity))
            water.loadOutcomeForTest shouldBe IpnsHighWaterLoad.Foreign
            val id = IpnsIdentity.generate()
            water.offer(id.validated(sequence = 3))
            water.minSequence(id.peerId) shouldBe 3L
            water.stopAndClear()
            // also without a preceding load
            val unloaded = EncryptedFileIpnsHighWaterStore(file, identity)
            unloaded.save(marks(unloaded, 1))
            Files.readAllBytes(file).contentEquals(content) shouldBe true
        }

        test("the file of another identity is Invalid") {
            val file = newFile()
            val store = EncryptedFileIpnsHighWaterStore(file, identity)
            store.save(marks(store, 1))
            EncryptedFileIpnsHighWaterStore(file, DualKeyIdentity.generate()).load() shouldBe IpnsHighWaterLoad.Invalid
        }

        test("a directory, a symlink and an oversized file are Foreign and stay untouched") {
            val asDirectory = newFile()
            Files.createDirectories(asDirectory)
            val directoryStore = EncryptedFileIpnsHighWaterStore(asDirectory, identity)
            directoryStore.load() shouldBe IpnsHighWaterLoad.Foreign
            directoryStore.save(marks(directoryStore, 1))
            Files.isDirectory(asDirectory) shouldBe true

            val link = newFile()
            Files.createDirectories(link.parent)
            val target = link.resolveSibling("target")
            Files.write(target, byteArrayOf(1, 2, 3))
            if ("posix" in link.fileSystem.supportedFileAttributeViews()) {
                Files.createSymbolicLink(link, target)
                val linkStore = EncryptedFileIpnsHighWaterStore(link, identity)
                linkStore.load() shouldBe IpnsHighWaterLoad.Foreign
                linkStore.save(marks(linkStore, 1))
                Files.isSymbolicLink(link) shouldBe true
                Files.readAllBytes(target).size shouldBe 3
            }

            val big = newFile()
            Files.createDirectories(big.parent)
            Files.write(big, ByteArray(16 * 1024 + 1))
            val bigStore = EncryptedFileIpnsHighWaterStore(big, identity)
            bigStore.load() shouldBe IpnsHighWaterLoad.Foreign
            bigStore.save(marks(bigStore, 1))
            Files.size(big) shouldBe 16 * 1024 + 1L
        }

        test("a leftover temporary file disturbs neither load nor save") {
            val file = newFile()
            Files.createDirectories(file.parent)
            val tmp = file.resolveSibling("$IPNS_HIGH_WATER_FILE.tmp")
            Files.write(tmp, byteArrayOf(1))
            val store = EncryptedFileIpnsHighWaterStore(file, identity)
            store.load() shouldBe IpnsHighWaterLoad.Missing
            Files.exists(tmp) shouldBe false
            Files.write(tmp, byteArrayOf(1))
            val written = marks(store, 1)
            store.save(written)
            Files.exists(tmp) shouldBe false
            loadedMarks(file, identity) shouldContainExactly written
        }

        test("after close a save changes nothing") {
            val file = newFile()
            val store = EncryptedFileIpnsHighWaterStore(file, identity)
            store.save(marks(store, 1))
            val before = Files.readAllBytes(file)
            val more = marks(store, 2)
            store.close()
            store.save(more)
            Files.readAllBytes(file).contentEquals(before) shouldBe true
        }

        test("implausible content inside an authentic file is Invalid, a far expiry drops only that entry") {
            val file = newFile()
            val store = EncryptedFileIpnsHighWaterStore(file, identity)
            store.save(emptyList())
            val now = Instant.now().epochSecond

            fun plain(
                count: Int,
                vararg slots: Triple<Int, Long, Long>,
            ): ByteArray {
                val buffer = ByteBuffer.allocate(2 + 256 * 48)
                buffer.putShort(count.toShort())
                for ((tag, sequence, expiry) in slots) {
                    buffer.put(ByteArray(32) { tag.toByte() })
                    buffer.putLong(sequence)
                    buffer.putLong(expiry)
                }
                return buffer.array()
            }
            val invalid =
                listOf(
                    plain(257),
                    plain(1, Triple(1, -1L, now)),
                    plain(1, Triple(0, 1L, now)),
                    plain(2, Triple(1, 1L, now), Triple(1, 2L, now)),
                    plain(0, Triple(1, 1L, now)),
                )
            for (content in invalid) {
                Files.write(file, store.seal(content))
                EncryptedFileIpnsHighWaterStore(file, identity).load() shouldBe IpnsHighWaterLoad.Invalid
            }
            Files.write(
                file,
                store.seal(plain(3, Triple(1, 1L, Long.MAX_VALUE), Triple(2, 2L, now + 60), Triple(3, 3L, -5L))),
            )
            loadedMarks(file, identity).map { it.sequence } shouldContainExactly listOf(2L)
        }

        test("the expiry bound on load follows the injected limits") {
            val file = newFile()
            val now = Instant.now().epochSecond
            val limits = DhtLimits(maxRecordValidity = java.time.Duration.ofHours(1))
            val store = EncryptedFileIpnsHighWaterStore(file, identity, limits = limits)
            store.save(
                listOf(
                    IpnsMark(IpnsNameTag(ByteArray(32) { 1 }), 1L, now + 600),
                    IpnsMark(IpnsNameTag(ByteArray(32) { 2 }), 2L, now + 2 * 3600),
                ),
            )
            val loaded = EncryptedFileIpnsHighWaterStore(file, identity, limits = limits).load()
            loaded.shouldBeInstanceOf<IpnsHighWaterLoad.Loaded>().marks.map { it.sequence } shouldContainExactly
                listOf(1L)
            val withDefaults = EncryptedFileIpnsHighWaterStore(file, identity).load()
            withDefaults.shouldBeInstanceOf<IpnsHighWaterLoad.Loaded>().marks.map { it.sequence } shouldContainExactly
                listOf(1L, 2L)
        }

        test("no log line carries a name or a tag, and toString is redacted") {
            val root = LoggerFactory.getLogger("net.lapisphilosophorum.lapisnet.storage") as Logger
            val appender = ListAppender<ILoggingEvent>().also { it.start() }
            root.addAppender(appender)
            try {
                val file = newFile()
                val store = EncryptedFileIpnsHighWaterStore(file, identity)
                val id = IpnsIdentity.generate()
                val tag = store.tagFor(id.peerId)
                val mark = IpnsMark(tag, 1, Instant.now().epochSecond + 60)
                Files.createDirectories(file.parent)
                Files.write(file, byteArrayOf(1, 2, 3))
                RemoteIpnsHighWater(wallClock = Instant::now, store = store).offer(id.validated(sequence = 1))
                Files.write(file, "LNHW".toByteArray() + byteArrayOf(9))
                RemoteIpnsHighWater(wallClock = Instant::now, store = EncryptedFileIpnsHighWaterStore(file, identity))
                appender.list.size shouldNotBe 0
                val text = appender.list.joinToString("\n") { it.formattedMessage }
                val secrets =
                    listOf(
                        id.peerId.toBase58(),
                        HexFormat.of().formatHex(tag.bytes),
                        Base64.getEncoder().encodeToString(tag.bytes),
                        file.toString(),
                    )
                secrets.forEach { text shouldNotContain it }
                listOf(tag, mark, IpnsHighWaterLoad.Loaded(listOf(mark)), store).forEach {
                    it.toString() shouldNotContain HexFormat.of().formatHex(tag.bytes)
                    it.toString() shouldNotContain id.peerId.toBase58()
                }
            } finally {
                root.detachAppender(appender)
            }
        }
    })
