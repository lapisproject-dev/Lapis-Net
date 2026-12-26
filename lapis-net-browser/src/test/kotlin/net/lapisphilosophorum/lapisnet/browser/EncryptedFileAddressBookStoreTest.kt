package net.lapisphilosophorum.lapisnet.browser

import ch.qos.logback.classic.Logger
import ch.qos.logback.classic.spi.ILoggingEvent
import ch.qos.logback.core.read.ListAppender
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldNotContain
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.coroutines.runBlocking
import net.lapisphilosophorum.lapisnet.browser.addressbook.AddressBookEntry
import net.lapisphilosophorum.lapisnet.browser.addressbook.AddressBookFileCodec
import net.lapisphilosophorum.lapisnet.browser.addressbook.AddressBookLoadState
import net.lapisphilosophorum.lapisnet.browser.addressbook.AddressBookService
import net.lapisphilosophorum.lapisnet.browser.addressbook.EncryptedFileAddressBookStore
import net.lapisphilosophorum.lapisnet.browser.addressbook.PutOutcome
import net.lapisphilosophorum.lapisnet.browser.addressbook.RemoveOutcome
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import org.slf4j.LoggerFactory
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions

private fun key() = DualKeyIdentity.generate().secp256k1KeyPair.publicKey

private fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }

private fun directory(): Path = Files.createTempDirectory("address-book-store").resolve("address-book")

private fun bookFile(dir: Path) = dir.resolve("address-book.bin")

private fun open(
    dir: Path,
    identity: DualKeyIdentity,
): Pair<EncryptedFileAddressBookStore, EncryptedFileAddressBookStore.LoadResult> {
    val store = EncryptedFileAddressBookStore(dir, identity)
    return store to store.load()
}

private fun loaded(result: EncryptedFileAddressBookStore.LoadResult) =
    result.shouldBeInstanceOf<EncryptedFileAddressBookStore.LoadResult.Loaded>()

/** Runs [block] while [path] has no permissions; does nothing where that does not stop reading (root, Windows). */
private fun withoutPermissions(
    path: Path,
    block: () -> Unit,
) {
    if ("posix" !in path.fileSystem.supportedFileAttributeViews()) return
    val before = Files.getPosixFilePermissions(path)
    Files.setPosixFilePermissions(path, emptySet())
    try {
        if (!Files.isReadable(path)) block()
    } finally {
        Files.setPosixFilePermissions(path, before)
    }
}

private fun writeOne(
    dir: Path,
    identity: DualKeyIdentity,
    name: String = "Alice",
) {
    val (store, _) = open(dir, identity)
    store.write(listOf(AddressBookEntry(key(), name, "a note")))
    store.close()
}

class EncryptedFileAddressBookStoreTest :
    FunSpec({
        val identity = DualKeyIdentity.generate()

        /** [damage] makes the file invalid: it is set aside byte for byte and the book starts empty. */
        fun expectSetAside(damage: (Path, EncryptedFileAddressBookStore) -> Unit) {
            val dir = directory()
            writeOne(dir, identity)
            EncryptedFileAddressBookStore(dir, identity).use { damage(bookFile(dir), it) }
            val bytes = Files.readAllBytes(bookFile(dir))
            val (store, result) = open(dir, identity)
            val loaded = loaded(result)
            loaded.entries.shouldBeEmpty()
            loaded.setAside shouldBe true
            store.loadState shouldBe AddressBookLoadState.DAMAGED_SET_ASIDE
            store.persisted shouldBe true
            Files.exists(bookFile(dir)) shouldBe false
            Files.readAllBytes(dir.resolve("address-book.bin.unreadable")).toList() shouldBe bytes.toList()
            store.close()
        }

        test("entries survive a round trip; the file is encrypted and owner-only") {
            val dir = directory()
            val first = AddressBookEntry(key(), "Alice", "line one\nline two")
            val second = AddressBookEntry(key(), "Zo\u00eb \ud83d\ude00", "")
            val (store, result) = open(dir, identity)
            loaded(result).entries.shouldBeEmpty()
            store.write(listOf(first, second))
            store.close()
            val raw = Files.readAllBytes(bookFile(dir)).toString(Charsets.ISO_8859_1)
            raw.startsWith("LNAB") shouldBe true
            raw shouldNotContain "Alice"
            if ("posix" in dir.fileSystem.supportedFileAttributeViews()) {
                Files.getPosixFilePermissions(dir) shouldBe PosixFilePermissions.fromString("rwx------")
                Files.getPosixFilePermissions(bookFile(dir)) shouldBe PosixFilePermissions.fromString("rw-------")
            }
            val (again, reloaded) = open(dir, identity)
            loaded(reloaded).entries.map { Triple(it.publicKey, it.name, it.note) } shouldBe
                listOf(first, second).map { Triple(it.publicKey, it.name, it.note) }
            again.close()
        }

        test("the directory of another identity is not touched and nothing is written into it") {
            val dir = directory()
            writeOne(dir, identity)
            val before =
                Files
                    .list(dir)
                    .use { files ->
                        files.toList()
                    }.associateWith { Files.readAllBytes(it).toList() }
            val (store, result) = open(dir, DualKeyIdentity.generate())
            result shouldBe EncryptedFileAddressBookStore.LoadResult.NotPersisted
            store.loadState shouldBe AddressBookLoadState.FOREIGN_DIRECTORY
            store.persisted shouldBe false
            shouldThrowIo { store.write(emptyList()) }
            store.close()
            Files.list(dir).use { files -> files.toList() }.associateWith { Files.readAllBytes(it).toList() } shouldBe
                before
        }

        test("a tampered, truncated, oversized or over-full file is set aside") {
            expectSetAside { file, _ ->
                val bytes = Files.readAllBytes(file)
                bytes[bytes.size - 1] = (bytes[bytes.size - 1].toInt() xor 1).toByte()
                Files.write(file, bytes)
            }
            expectSetAside { file, _ -> Files.write(file, Files.readAllBytes(file).copyOf(24)) }
            expectSetAside { file, _ -> Files.write(file, ByteArray(3 * 1024 * 1024)) }
            expectSetAside { file, store ->
                // 1001 well-formed entries in a correctly sealed file
                val entries = List(1001) { AddressBookEntry(key(), "n$it", "") }
                Files.write(file, store.seal(AddressBookFileCodec.encodePlain(entries)))
            }
            expectSetAside { file, store ->
                val twice = AddressBookEntry(key(), "Alice", "")
                Files.write(file, store.seal(AddressBookFileCodec.encodePlain(listOf(twice, twice))))
            }
            expectSetAside { file, store ->
                val bad = listOf(AddressBookEntry(key(), "a\u202eb", ""))
                Files.write(file, store.seal(AddressBookFileCodec.encodePlain(bad)))
            }
            expectSetAside { file, store ->
                val plain = AddressBookFileCodec.encodePlain(listOf(AddressBookEntry(key(), "Alice", "")))
                Files.write(file, store.seal(plain + 0))
            }
            expectSetAside { file, store ->
                // a count that promises more than there is
                val plain =
                    ByteBuffer
                        .allocate(3)
                        .put(1)
                        .putShort(2)
                        .array()
                Files.write(file, store.seal(plain))
            }
        }

        test("with every set-aside slot taken the damaged file stays and the book is kept in memory") {
            val dir = directory()
            writeOne(dir, identity)
            Files.write(bookFile(dir), ByteArray(10))
            Files.writeString(dir.resolve("address-book.bin.unreadable"), "x")
            for (slot in 1 until 8) Files.writeString(dir.resolve("address-book.bin.unreadable.$slot"), "x")
            val (store, result) = open(dir, identity)
            result shouldBe EncryptedFileAddressBookStore.LoadResult.NotPersisted
            store.persisted shouldBe false
            store.loadState shouldBe AddressBookLoadState.DAMAGED_KEPT
            Files.readAllBytes(bookFile(dir)).size shouldBe 10
            store.close()
        }

        test("a truncated owner file is reported as foreign and nothing is changed") {
            val dir = directory()
            writeOne(dir, identity)
            val marker = dir.resolve("owner.bin")
            Files.write(marker, Files.readAllBytes(marker).copyOf(10))
            val bytes = Files.readAllBytes(bookFile(dir)).toList()
            val (store, result) = open(dir, identity)
            result shouldBe EncryptedFileAddressBookStore.LoadResult.NotPersisted
            store.loadState shouldBe AddressBookLoadState.FOREIGN_DIRECTORY
            Files.readAllBytes(bookFile(dir)).toList() shouldBe bytes
            store.close()
        }

        test("an owner file that can not be read is unreadable, not foreign") {
            val dir = directory()
            writeOne(dir, identity)
            val marker = dir.resolve("owner.bin")
            withoutPermissions(marker) {
                val (store, result) = open(dir, identity)
                result shouldBe EncryptedFileAddressBookStore.LoadResult.NotPersisted
                store.loadState shouldBe AddressBookLoadState.UNREADABLE
                store.close()
            }
        }

        test("a file that appears after loading and can not be read is unreadable and stays") {
            val dir = directory()
            val (store, result) = open(dir, identity)
            loaded(result)
            Files.createDirectories(dir)
            Files.writeString(bookFile(dir), "somebody else wrote this")
            withoutPermissions(bookFile(dir)) {
                shouldThrowIo { store.write(emptyList()) }
                store.loadState shouldBe AddressBookLoadState.UNREADABLE
            }
            Files.readString(bookFile(dir)) shouldBe "somebody else wrote this"
            store.close()
        }

        test("a file of a newer version is left alone") {
            val dir = directory()
            writeOne(dir, identity)
            val bytes = Files.readAllBytes(bookFile(dir))
            bytes[4] = 2
            Files.write(bookFile(dir), bytes)
            val (store, result) = open(dir, identity)
            result shouldBe EncryptedFileAddressBookStore.LoadResult.NotPersisted
            store.loadState shouldBe AddressBookLoadState.FOREIGN_FILE
            shouldThrowIo { store.write(emptyList()) }
            Files.readAllBytes(bookFile(dir)).toList() shouldBe bytes.toList()
            store.close()
        }

        test("a file this instance has never seen is not overwritten, only moved aside") {
            val dir = directory()
            val (store, result) = open(dir, identity)
            loaded(result)
            Files.createDirectories(dir)
            Files.writeString(bookFile(dir), "somebody else wrote this")
            store.write(listOf(AddressBookEntry(key(), "Alice", "")))
            Files.readString(dir.resolve("address-book.bin.unreadable")) shouldBe "somebody else wrote this"
            store.close()
        }

        test("removing the last entry leaves an encrypted empty list; a stale temporary file is removed") {
            val dir = directory()
            val own = identity.secp256k1KeyPair.publicKey
            val store = EncryptedFileAddressBookStore(dir, identity)
            val service = AddressBookService(own, store)
            val peer = key()
            runBlocking {
                service.put(peer, "Alice", "", false).shouldBeInstanceOf<PutOutcome.Saved>().persisted shouldBe true
                service.remove(peer) shouldBe RemoveOutcome.REMOVED
                service.remove(peer) shouldBe RemoveOutcome.UNKNOWN
            }
            store.close()
            Files.exists(bookFile(dir)) shouldBe true
            Files.writeString(dir.resolve("address-book.bin.tmp"), "half")
            val (again, result) = open(dir, identity)
            loaded(result).entries.shouldBeEmpty()
            Files.exists(dir.resolve("address-book.bin.tmp")) shouldBe false
            again.close()
        }

        test("a failed write changes nothing: neither the memory nor the file") {
            val dir = directory()
            val store = EncryptedFileAddressBookStore(dir, identity)
            val service = AddressBookService(identity.secp256k1KeyPair.publicKey, store)
            val kept = key()
            runBlocking {
                service.put(kept, "Alice", "", false).shouldBeInstanceOf<PutOutcome.Saved>()
                // a directory in place of the temporary file makes the atomic write fail
                Files.createDirectories(dir.resolve("address-book.bin.tmp").resolve("child"))
                val before = Files.readAllBytes(bookFile(dir)).toList()
                service.put(key(), "Bob", "", false) shouldBe PutOutcome.NotSaved
                service.remove(kept) shouldBe RemoveOutcome.NOT_SAVED
                service.list().map { it.name } shouldBe listOf("Alice")
                Files.readAllBytes(bookFile(dir)).toList() shouldBe before
            }
            store.close()
        }

        test("without a usable store changes are kept in memory and reported as not persisted") {
            val service = AddressBookService(identity.secp256k1KeyPair.publicKey, null)
            runBlocking {
                service.put(key(), "Alice", "", false).shouldBeInstanceOf<PutOutcome.Saved>().persisted shouldBe false
                service.status().persisted shouldBe false
                service.status().count shouldBe 1
            }
        }

        test("nothing about the content reaches toString or the log") {
            val dir = directory()
            val root = LoggerFactory.getLogger(org.slf4j.Logger.ROOT_LOGGER_NAME) as Logger
            val appender = ListAppender<ILoggingEvent>().also { it.start() }
            root.addAppender(appender)
            val peer = key()
            try {
                val store = EncryptedFileAddressBookStore(dir, identity)
                val service = AddressBookService(identity.secp256k1KeyPair.publicKey, store)
                runBlocking { service.put(peer, "secret-name", "secret-note", false) }
                store.toString() shouldContain "REDACTED"
                store.close()
                // damaged, then another identity: both paths warn
                Files.write(bookFile(dir), ByteArray(10))
                open(dir, identity).first.close()
                open(dir, DualKeyIdentity.generate()).first.close()
            } finally {
                root.detachAppender(appender)
            }
            val log = appender.list.joinToString("\n") { it.formattedMessage }
            log shouldContain "address book"
            listOf("secret-name", "secret-note", hex(peer.bytes), peer.fingerprint(), dir.toString()).forEach {
                log shouldNotContain it
            }
        }
    })

private fun shouldThrowIo(block: () -> Unit) {
    io.kotest.assertions.throwables
        .shouldThrow<IOException> { block() }
}
