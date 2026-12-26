package net.lapisphilosophorum.lapisnet.storage.atrest

import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldNotContain
import java.io.IOException
import java.nio.file.FileSystems
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import java.security.SecureRandom

private val posix = "posix" in FileSystems.getDefault().supportedFileAttributeViews()

class AtRestFilesTest :
    FunSpec({
        test("a refusal before the rename keeps the old file and removes the temporary one") {
            val dir = Files.createTempDirectory("atrest")
            val file = dir.resolve("a.bin")
            val tmp = dir.resolve("a.bin.tmp")
            AtRestFiles.writeAtomically(file, byteArrayOf(1), "test")
            shouldThrow<IllegalStateException> {
                AtRestFiles.writeAtomically(file, byteArrayOf(2), "test", tmp) { written ->
                    Files.readAllBytes(written).toList() shouldBe listOf<Byte>(2)
                    error("no")
                }
            }
            Files.readAllBytes(file).toList() shouldBe listOf<Byte>(1)
            Files.exists(tmp) shouldBe false
        }

        test("atomic write replaces the file, owner-only, without temporary leftovers") {
            val dir = Files.createTempDirectory("atrest").resolve("store")
            AtRestFiles.ensureOwnerOnlyDirectory(dir, "test")
            val file = dir.resolve("a.bin")
            AtRestFiles.writeAtomically(file, byteArrayOf(1), "test")
            AtRestFiles.writeAtomically(file, byteArrayOf(2, 3), "test")
            Files.readAllBytes(file).toList() shouldBe listOf<Byte>(2, 3)
            Files.list(dir).use { it.count() } shouldBe 1L
            if (posix) {
                PosixFilePermissions.toString(Files.getPosixFilePermissions(file)) shouldBe "rw-------"
                PosixFilePermissions.toString(Files.getPosixFilePermissions(dir)) shouldBe "rwx------"
            }
        }

        test("a failed write names neither the path nor a cause") {
            val missing = Files.createTempDirectory("atrest").resolve("secret-directory-name")
            val failure =
                shouldThrow<IOException> {
                    AtRestFiles.writeAtomically(missing.resolve("a.bin"), byteArrayOf(1), "test")
                }
            failure.cause shouldBe null
            failure.message!! shouldNotContain "secret-directory-name"
        }

        test("readBounded refuses a longer file") {
            val file = Files.createTempFile("atrest", ".bin")
            Files.write(file, ByteArray(10))
            AtRestFiles.readBounded(file, 10)!!.size shouldBe 10
            AtRestFiles.readBounded(file, 9) shouldBe null
        }

        test("moveAside uses numbered slots, never overwrites and gives up when they are full") {
            val dir = Files.createTempDirectory("atrest")
            val file = dir.resolve("a.bin")
            repeat(3) { i ->
                Files.write(file, byteArrayOf(i.toByte()))
                AtRestFiles.moveAside(file, maxSlots = 3) shouldBe true
            }
            Files.write(file, byteArrayOf(9))
            AtRestFiles.moveAside(file, maxSlots = 3) shouldBe false
            Files.readAllBytes(file).toList() shouldBe listOf<Byte>(9)
            Files.readAllBytes(dir.resolve("a.bin.unreadable")).toList() shouldBe listOf<Byte>(0)
            Files.readAllBytes(dir.resolve("a.bin.unreadable.2")).toList() shouldBe listOf<Byte>(2)
        }

        test("an owner marker opens only for its owner") {
            val dir = Files.createTempDirectory("atrest")

            fun marker(
                key: Int,
                owner: Int,
            ) = AtRestOwnerMarker(
                "OWNR".toByteArray(),
                "me".toByteArray(),
                ByteArray(32) { owner.toByte() },
                AtRestAead(ByteArray(32) { key.toByte() }, SecureRandom()),
            )
            marker(1, 1).write(dir, "test")
            val file = dir.resolve(AtRestOwnerMarker.FILE_NAME)
            marker(1, 1).isOwn(file) shouldBe true
            marker(2, 1).isOwn(file) shouldBe false
            marker(1, 2).isOwn(file) shouldBe false
            marker(1, 1).isOwn(dir.resolve("absent")) shouldBe false
        }
    })
