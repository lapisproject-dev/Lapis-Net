package net.lapisphilosophorum.lapisnet.browser

import ch.qos.logback.classic.Logger
import ch.qos.logback.classic.spi.ILoggingEvent
import ch.qos.logback.core.read.ListAppender
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldNotContain
import io.kotest.matchers.types.shouldBeInstanceOf
import net.lapisphilosophorum.lapisnet.browser.blocklist.BlockListEntry
import net.lapisphilosophorum.lapisnet.browser.blocklist.BlockListFileCodec
import net.lapisphilosophorum.lapisnet.browser.blocklist.BlockListLoadState
import net.lapisphilosophorum.lapisnet.browser.blocklist.BlockState
import net.lapisphilosophorum.lapisnet.browser.blocklist.EncryptedFileBlockListStore
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import org.slf4j.LoggerFactory
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions

private fun key() = DualKeyIdentity.generate().secp256k1KeyPair.publicKey

private fun directory(): Path = Files.createTempDirectory("block-list-store").resolve("block-list")

private fun listFile(dir: Path) = dir.resolve("block-list.bin")

private fun open(
    dir: Path,
    identity: DualKeyIdentity,
): Pair<EncryptedFileBlockListStore, EncryptedFileBlockListStore.LoadResult> {
    val store = EncryptedFileBlockListStore(dir, identity)
    return store to store.load()
}

private fun loaded(result: EncryptedFileBlockListStore.LoadResult) =
    result.shouldBeInstanceOf<EncryptedFileBlockListStore.LoadResult.Loaded>()

private fun writeOne(
    dir: Path,
    identity: DualKeyIdentity,
) {
    val (store, _) = open(dir, identity)
    store.write(listOf(BlockListEntry(key(), BlockState.BLOCK, 7)))
    store.close()
}

private fun contents(dir: Path) =
    Files.list(dir).use { files -> files.toList() }.associateWith { Files.readAllBytes(it).toList() }

class EncryptedFileBlockListStoreTest :
    FunSpec({
        val identity = DualKeyIdentity.generate()

        fun expectSetAside(damage: (Path, EncryptedFileBlockListStore) -> Unit) {
            val dir = directory()
            writeOne(dir, identity)
            EncryptedFileBlockListStore(dir, identity).use { damage(listFile(dir), it) }
            val bytes = Files.readAllBytes(listFile(dir))
            val (store, result) = open(dir, identity)
            val loaded = loaded(result)
            loaded.entries.shouldBeEmpty()
            loaded.setAside shouldBe true
            store.loadState shouldBe BlockListLoadState.DAMAGED_SET_ASIDE
            Files.exists(listFile(dir)) shouldBe false
            Files.readAllBytes(dir.resolve("block-list.bin.unreadable")).toList() shouldBe bytes.toList()
            store.close()
        }

        test("round trip, encrypted, owner-only, atomic and with a fresh nonce on every write") {
            val dir = directory()
            val entry = BlockListEntry(key(), BlockState.MUTE, 1_700_000_000)
            val (store, result) = open(dir, identity)
            loaded(result).entries.shouldBeEmpty()
            store.write(listOf(entry))
            val first = Files.readAllBytes(listFile(dir))
            store.write(listOf(entry))
            Files.readAllBytes(listFile(dir)).toList() shouldNotBe first.toList()
            store.close()
            first.copyOf(4).toString(Charsets.US_ASCII) shouldBe "LNBL"
            first.toString(Charsets.ISO_8859_1) shouldNotContain entry.publicKey.bytes.toString(Charsets.ISO_8859_1)
            Files.exists(dir.resolve("block-list.bin.tmp")) shouldBe false
            if ("posix" in dir.fileSystem.supportedFileAttributeViews()) {
                Files.getPosixFilePermissions(dir) shouldBe PosixFilePermissions.fromString("rwx------")
                Files.getPosixFilePermissions(listFile(dir)) shouldBe PosixFilePermissions.fromString("rw-------")
            }
            val (again, reloaded) = open(dir, identity)
            loaded(reloaded).entries.single().publicKey shouldBe entry.publicKey
            again.close()
        }

        test("the directory of another identity is not touched") {
            val dir = directory()
            writeOne(dir, identity)
            val before = contents(dir)
            val (store, result) = open(dir, DualKeyIdentity.generate())
            result shouldBe EncryptedFileBlockListStore.LoadResult.NotPersisted
            store.loadState shouldBe BlockListLoadState.FOREIGN_DIRECTORY
            shouldThrow<IOException> { store.write(emptyList()) }
            store.close()
            contents(dir) shouldBe before
        }

        test("a newer format and something that is no regular file are left alone") {
            val dir = directory()
            writeOne(dir, identity)
            val newer = Files.readAllBytes(listFile(dir)).also { it[4] = 2 }
            Files.write(listFile(dir), newer)
            val (store, result) = open(dir, identity)
            result shouldBe EncryptedFileBlockListStore.LoadResult.NotPersisted
            store.loadState shouldBe BlockListLoadState.FOREIGN_FILE
            shouldThrow<IOException> { store.write(emptyList()) }
            Files.readAllBytes(listFile(dir)).toList() shouldBe newer.toList()
            store.close()

            Files.delete(listFile(dir))
            Files.createDirectory(listFile(dir))
            val (other, again) = open(dir, identity)
            again shouldBe EncryptedFileBlockListStore.LoadResult.NotPersisted
            other.loadState shouldBe BlockListLoadState.FOREIGN_FILE
            other.close()
        }

        test("a tampered, truncated, oversized or invalid file is set aside byte for byte") {
            expectSetAside { file, _ ->
                val bytes = Files.readAllBytes(file)
                bytes[bytes.size - 1] = (bytes[bytes.size - 1].toInt() xor 1).toByte()
                Files.write(file, bytes)
            }
            expectSetAside { file, _ -> Files.write(file, Files.readAllBytes(file).copyOf(24)) }
            expectSetAside { file, _ -> Files.write(file, ByteArray(100 * 1024)) }
            expectSetAside { file, store ->
                val twice = BlockListEntry(key(), BlockState.MUTE, 1)
                Files.write(file, store.seal(BlockListFileCodec.encodePlain(listOf(twice, twice))))
            }
        }

        test("a set-aside list is reported on every start until a new one is written") {
            val dir = directory()
            writeOne(dir, identity)
            Files.write(listFile(dir), ByteArray(10))
            open(dir, identity).first.close()
            val (store, result) = open(dir, identity)
            loaded(result).setAside shouldBe true
            store.loadState shouldBe BlockListLoadState.DAMAGED_SET_ASIDE
            store.writeEmptyAfterReset()
            store.loadState shouldBe BlockListLoadState.OK
            store.close()
            val (again, reloaded) = open(dir, identity)
            loaded(reloaded).setAside shouldBe false
            again.loadState shouldBe BlockListLoadState.OK
            Files.exists(dir.resolve("block-list.bin.unreadable")) shouldBe true
            again.close()
        }

        test("with every set-aside slot taken the file stays; a reset fails until there is room") {
            val dir = directory()
            writeOne(dir, identity)
            Files.write(listFile(dir), ByteArray(10))
            val slots =
                listOf("block-list.bin.unreadable") + (1 until 8).map { "block-list.bin.unreadable.$it" }
            slots.forEach { Files.writeString(dir.resolve(it), "x") }
            val (store, result) = open(dir, identity)
            result shouldBe EncryptedFileBlockListStore.LoadResult.NotPersisted
            store.loadState shouldBe BlockListLoadState.DAMAGED_KEPT
            shouldThrow<IOException> { store.writeEmptyAfterReset() }
            store.loadState shouldBe BlockListLoadState.DAMAGED_KEPT
            Files.readAllBytes(listFile(dir)).size shouldBe 10
            Files.delete(dir.resolve("block-list.bin.unreadable.7"))
            store.writeEmptyAfterReset()
            store.loadState shouldBe BlockListLoadState.OK
            store.persisted shouldBe true
            store.close()
        }

        test("a file that was never read is not overwritten") {
            val dir = directory()
            val (store, _) = open(dir, identity)
            writeOne(dir, identity)
            val foreign = Files.readAllBytes(listFile(dir)).toList()
            store.write(emptyList())
            // it was moved aside first, nothing is lost
            Files.readAllBytes(dir.resolve("block-list.bin.unreadable")).toList() shouldBe foreign
            store.close()
        }

        test("neither log nor toString shows a key") {
            val dir = directory()
            writeOne(dir, identity)
            Files.write(listFile(dir), ByteArray(10))
            val entry = BlockListEntry(key(), BlockState.BLOCK, 1)
            val hex = entry.publicKey.bytes.joinToString("") { "%02x".format(it) }
            val root = LoggerFactory.getLogger(org.slf4j.Logger.ROOT_LOGGER_NAME) as Logger
            val appender = ListAppender<ILoggingEvent>().also { it.start() }
            root.addAppender(appender)
            try {
                val (store, _) = open(dir, identity)
                store.writeEmptyAfterReset()
                store.write(listOf(entry))
                store.toString() shouldContain "REDACTED"
                entry.toString() shouldContain "REDACTED"
                store.close()
            } finally {
                root.detachAppender(appender)
            }
            val logged = appender.list.joinToString("\n") { it.formattedMessage }
            logged shouldContain "set aside"
            logged shouldNotContain hex
            logged shouldNotContain entry.publicKey.fingerprint()
            logged shouldNotContain dir.toString()
        }
    })
