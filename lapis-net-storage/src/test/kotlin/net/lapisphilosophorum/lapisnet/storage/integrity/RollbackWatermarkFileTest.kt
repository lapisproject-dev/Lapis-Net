package net.lapisphilosophorum.lapisnet.storage.integrity

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.ints.shouldBeLessThan
import io.kotest.matchers.shouldBe
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.storage.atrest.AtRestAead
import net.lapisphilosophorum.lapisnet.storage.atrest.AtRestKeys
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import java.security.SecureRandom

private fun watermarkPath(directory: Path): Path = directory.resolve(ROLLBACK_WATERMARK_FILE)

/** A correctly sealed file around arbitrary plaintext. */
private fun sealed(
    identity: DualKeyIdentity,
    plain: ByteArray,
): ByteArray {
    val key =
        AtRestKeys.hkdf(
            identity.secp256k1KeyPair.privateKey.bytes,
            "LapisNet:rollback-watermark:aead:v1".toByteArray(),
        )
    val magic = "LNRW".toByteArray()
    val hash = MessageDigest.getInstance("SHA-256").digest(identity.secp256k1KeyPair.publicKey.bytes)
    return AtRestAead(key, SecureRandom()).seal(magic, 1, magic + byteArrayOf(1) + hash, plain)
}

private fun plainWith(
    entries: List<Triple<Int, Long, Int>>,
    trailing: Int = 0,
): ByteArray {
    val buffer = ByteBuffer.allocate(29 + entries.sumOf { 11 + it.third * 8 } + trailing)
    buffer.put(1).putInt(-1).putInt(-1)
    repeat(4) { buffer.putInt(0) }
    buffer.putInt(entries.size)
    for ((category, tag, n) in entries) {
        buffer
            .put(category.toByte())
            .putLong(tag)
            .put(0)
            .put(n.toByte())
        repeat(n) { buffer.putLong(it.toLong()) }
    }
    return buffer.array()
}

class RollbackWatermarkFileTest :
    FunSpec({
        val identity = DualKeyIdentity.generate()

        fun expectSetAside(content: (Path) -> Unit) {
            val directory = newDirectory()
            write(directory, "veritas-grants.manifest", "v")
            run(directory, identity)
            content(watermarkPath(directory))
            val status = run(directory, identity)
            status.state shouldBe IntegrityState.WATERMARK_UNREADABLE
            status.missing + status.older + status.reappeared shouldBe 0
            Files.exists(
                watermarkPath(directory).resolveSibling("rollback-watermark.bin.unreadable"),
            ) shouldBe true
            run(directory, identity).state shouldBe IntegrityState.OK
        }

        test("a flipped bit, a truncated file and a wrong magic set the file aside") {
            expectSetAside { file ->
                val bytes = Files.readAllBytes(file)
                bytes[bytes.size - 1] = (bytes[bytes.size - 1].toInt() xor 1).toByte()
                Files.write(file, bytes)
            }
            expectSetAside { Files.write(it, Files.readAllBytes(it).copyOf(20)) }
            expectSetAside { Files.writeString(it, "not a watermark") }
            expectSetAside { Files.write(it, ByteArray(MAX_WATERMARK_BYTES + 1)) }
        }

        test("strict decoding: unknown category, long ring, duplicate tag, trailing bytes, truncated entries") {
            expectSetAside { Files.write(it, sealed(identity, plainWith(listOf(Triple(99, 1L, 1))))) }
            expectSetAside { Files.write(it, sealed(identity, plainWith(listOf(Triple(6, 1L, 2))))) }
            expectSetAside { Files.write(it, sealed(identity, plainWith(listOf(Triple(1, 1L, 1), Triple(1, 1L, 1))))) }
            expectSetAside { Files.write(it, sealed(identity, plainWith(listOf(Triple(1, 1L, 1), Triple(1, 2L, 1))))) }
            expectSetAside { Files.write(it, sealed(identity, plainWith(emptyList(), trailing = 1))) }
            expectSetAside { Files.write(it, sealed(identity, plainWith(listOf(Triple(1, 1L, 1))).copyOf(30))) }
        }

        test("a watermark with a code this build does not know is rejected as a whole") {
            val directory = newDirectory()
            val unknown = IntegrityCategory.entries.maxOf { it.code } + 1
            Files.createDirectories(watermarkPath(directory).parent)
            // one known and one unknown entry: the known one is not taken over either (what a downgraded build sees)
            Files.write(
                watermarkPath(directory),
                sealed(identity, plainWith(listOf(Triple(1, 1L, 1), Triple(unknown, 2L, 1)))),
            )
            RollbackWatermarkFile(watermarkPath(directory), identity).use { file ->
                file.load() shouldBe WatermarkLoad.Invalid
            }
        }

        test("a watermark of another identity is set aside") {
            expectSetAside { file ->
                val other = newDirectory()
                run(other, DualKeyIdentity.generate())
                Files.write(file, Files.readAllBytes(watermarkPath(other)))
            }
        }

        test("a newer format is never overwritten and turns the check off") {
            val directory = newDirectory()
            run(directory, identity)
            val bytes = Files.readAllBytes(watermarkPath(directory))
            bytes[4] = 2
            Files.write(watermarkPath(directory), bytes)
            val status = run(directory, identity) { it.acknowledge() }
            status.state shouldBe IntegrityState.WATERMARK_NEWER_FORMAT
            Files.readAllBytes(watermarkPath(directory)).toList() shouldBe bytes.toList()
        }

        test("a symbolic link in place of the watermark is neither followed nor replaced") {
            val directory = newDirectory()
            val target = write(directory, "elsewhere", "keep me")
            Files.createDirectories(watermarkPath(directory).parent)
            Files.createSymbolicLink(watermarkPath(directory), target)
            run(directory, identity).state shouldBe IntegrityState.DISABLED
            Files.isSymbolicLink(watermarkPath(directory)) shouldBe true
            Files.readString(target) shouldBe "keep me"
        }

        test("the file is owner-only and leaves no temporary file") {
            val directory = newDirectory()
            run(directory, identity)
            val file = watermarkPath(directory)
            if ("posix" in file.fileSystem.supportedFileAttributeViews()) {
                Files.getPosixFilePermissions(file) shouldBe PosixFilePermissions.fromString("rw-------")
                Files.getPosixFilePermissions(file.parent) shouldBe PosixFilePermissions.fromString("rwx------")
            }
            Files.list(file.parent).use { it.count() } shouldBe 1L
        }

        test("the worst case stays below the size limit") {
            val entries =
                IntegrityCategory.entries.flatMap { category ->
                    val ring = List(category.ringSize) { it.toLong() }
                    (0 until category.maxEntries).map {
                        WatermarkEntry(category, it.toLong(), EntryStatus.PRESENT, ring)
                    } +
                        (0 until category.maxGoneEntries).map {
                            WatermarkEntry(category, -1L - it, EntryStatus.GONE, ring)
                        }
                }
            val directory = newDirectory()
            RollbackWatermarkFile(watermarkPath(directory), identity).use { file ->
                val watermark = RollbackWatermark(true, entries = entries)
                file.save(watermark)
                Files.size(watermarkPath(directory)).toInt() shouldBeLessThan MAX_WATERMARK_BYTES
                file.load() shouldBe WatermarkLoad.Loaded(watermark)
            }
        }
    })
