package net.lapisphilosophorum.lapisnet.core.fs

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermission
import java.nio.file.attribute.PosixFilePermissions

/**
 * Local-API hardening: pins [OwnerOnlyFiles]. POSIX-only; on a non-POSIX file system the whole spec is a no-op
 * (a skip is not a failure there).
 */
class OwnerOnlyFilesTest :
    FunSpec({
        val posix =
            java.nio.file.FileSystems
                .getDefault()
                .supportedFileAttributeViews()
                .contains("posix")

        fun perms(p: Path): String =
            PosixFilePermissions.toString(Files.getPosixFilePermissions(p, LinkOption.NOFOLLOW_LINKS))

        fun tmp(): Path = Files.createTempDirectory("owner-only-test")

        fun chmod(
            p: Path,
            s: String,
        ) {
            Files.setPosixFilePermissions(p, PosixFilePermissions.fromString(s))
        }

        test("createDirectories makes every missing nested component rwx------").config(enabled = posix) {
            val base = tmp()
            val deep = base.resolve("a/b/c")
            OwnerOnlyFiles.createDirectories(deep)
            perms(base.resolve("a")) shouldBe "rwx------"
            perms(base.resolve("a/b")) shouldBe "rwx------"
            perms(deep) shouldBe "rwx------"
        }

        test("createDirectories leaves an existing directory untouched").config(enabled = posix) {
            val base = tmp()
            val existing = base.resolve("exists")
            Files.createDirectory(existing)
            chmod(existing, "rwxrwxr-x")
            OwnerOnlyFiles.createDirectories(existing)
            perms(existing) shouldBe "rwxrwxr-x"
        }

        test("tighten fixes group/other bits recursively and counts").config(enabled = posix) {
            val root = tmp()
            val sub = Files.createDirectories(root.resolve("blocks/ab"))
            val file = Files.write(sub.resolve("x.blk"), byteArrayOf(1))
            chmod(root, "rwxrwxr-x")
            chmod(root.resolve("blocks"), "rwxrwxr-x")
            chmod(sub, "rwxrwxr-x")
            chmod(file, "rw-rw-r--")
            val report = OwnerOnlyFiles.tighten(root)
            report.posix shouldBe true
            report.directoriesTightened shouldBe 3
            report.filesTightened shouldBe 1
            report.notPermitted shouldBe 0
            perms(root) shouldBe "rwx------"
            perms(sub) shouldBe "rwx------"
            perms(file) shouldBe "rw-------"
        }

        test("tighten keeps owner bits as they are (read-only file stays read-only)").config(enabled = posix) {
            val root = tmp()
            val file = Files.write(root.resolve("ro"), byteArrayOf(1))
            chmod(file, "r--r--r--")
            OwnerOnlyFiles.tighten(root)
            perms(file) shouldBe "r--------"
        }

        test("a second run changes nothing (idempotent)").config(enabled = posix) {
            val root = tmp()
            Files.write(root.resolve("f"), byteArrayOf(1))
            chmod(root.resolve("f"), "rw-rw-rw-")
            OwnerOnlyFiles.tighten(root).filesTightened shouldBe 1
            val second = OwnerOnlyFiles.tighten(root)
            second.directoriesTightened shouldBe 0
            second.filesTightened shouldBe 0
        }

        test("symlinks are never followed: the external target keeps its mode").config(enabled = posix) {
            val outside = tmp()
            val target = Files.write(outside.resolve("secret"), byteArrayOf(1))
            chmod(target, "rw-rw-r--")
            val root = tmp()
            Files.createSymbolicLink(root.resolve("link"), target)
            val report = OwnerOnlyFiles.tighten(root)
            report.skippedLinks shouldBe 1
            perms(target) shouldBe "rw-rw-r--"
        }

        test("a symlinked root is resolved once and tightened").config(enabled = posix) {
            val real = tmp()
            val f = Files.write(real.resolve("f"), byteArrayOf(1))
            chmod(f, "rw-rw-r--")
            val holder = tmp()
            val link = Files.createSymbolicLink(holder.resolve("home"), real)
            OwnerOnlyFiles.tighten(link)
            perms(f) shouldBe "rw-------"
        }

        test("a failing setter is counted, never thrown").config(enabled = posix) {
            val root = tmp()
            val f = Files.write(root.resolve("f"), byteArrayOf(1))
            chmod(f, "rw-rw-r--")
            val report =
                OwnerOnlyFiles.tighten(root, setter = { _, _ -> throw IOException("denied") })
            (report.notPermitted > 0) shouldBe true
        }

        test("maxEntries truncates").config(enabled = posix) {
            val root = tmp()
            repeat(10) { Files.write(root.resolve("f$it"), byteArrayOf(1)) }
            val report = OwnerOnlyFiles.tighten(root, maxEntries = 3)
            report.truncated shouldBe true
        }

        test("non-recursive tighten touches only the root").config(enabled = posix) {
            val root = tmp()
            val f = Files.write(root.resolve("f"), byteArrayOf(1))
            chmod(root, "rwxrwxr-x")
            chmod(f, "rw-rw-r--")
            OwnerOnlyFiles.tighten(root, recursive = false)
            perms(root) shouldBe "rwx------"
            perms(f) shouldBe "rw-rw-r--"
        }

        test("owner-only permission sets are exactly 0700 and 0600") {
            OwnerOnlyFiles.DIRECTORY_PERMISSIONS shouldBe
                setOf(
                    PosixFilePermission.OWNER_READ,
                    PosixFilePermission.OWNER_WRITE,
                    PosixFilePermission.OWNER_EXECUTE,
                )
            OwnerOnlyFiles.FILE_PERMISSIONS shouldBe
                setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE)
        }
    })
