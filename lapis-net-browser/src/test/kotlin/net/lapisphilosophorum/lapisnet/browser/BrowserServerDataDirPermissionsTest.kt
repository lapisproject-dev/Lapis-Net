package net.lapisphilosophorum.lapisnet.browser

import io.kotest.assertions.withClue
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldNotContain
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermission
import java.nio.file.attribute.PosixFilePermissions
import kotlin.io.path.isDirectory
import kotlin.io.path.isRegularFile

private val GROUP_OTHER_BITS =
    setOf(
        PosixFilePermission.GROUP_READ,
        PosixFilePermission.GROUP_WRITE,
        PosixFilePermission.GROUP_EXECUTE,
        PosixFilePermission.OTHERS_READ,
        PosixFilePermission.OTHERS_WRITE,
        PosixFilePermission.OTHERS_EXECUTE,
    )

/** Every directory and regular file below (and including) [root] that still has a group or other bit. */
private fun looseEntries(root: Path): List<String> =
    Files.walk(root).use { stream ->
        stream
            .filter { it.isDirectory(LinkOption.NOFOLLOW_LINKS) || it.isRegularFile(LinkOption.NOFOLLOW_LINKS) }
            .filter { Files.getPosixFilePermissions(it, LinkOption.NOFOLLOW_LINKS).any { p -> p in GROUP_OTHER_BITS } }
            .map {
                root.relativize(it).toString().ifEmpty { "." } + " " +
                    PosixFilePermissions.toString(Files.getPosixFilePermissions(it, LinkOption.NOFOLLOW_LINKS))
            }.toList()
    }

/**
 * Local-API hardening: the data directory of a started [BrowserServer] is owner-only - freshly created, pre-existing with
 * loose modes, and after a restart. POSIX-only; on another file system the spec is skipped (not a failure).
 */
class BrowserServerDataDirPermissionsTest :
    FunSpec({
        val posix =
            java.nio.file.FileSystems
                .getDefault()
                .supportedFileAttributeViews()
                .contains("posix")

        fun postJson(
            server: BrowserServer,
            text: String,
        ) = rawHttp(
            server.boundPort,
            "POST",
            "/api/posts",
            mapOf(
                "Host" to "127.0.0.1:${server.boundPort}",
                "Content-Type" to "application/json",
                "Origin" to "http://127.0.0.1:${server.boundPort}",
            ),
            """{"text":"$text"}""",
        )

        test(
            "a fresh data directory is owner-only after start, in every nested directory and file",
        ).config(enabled = posix) {
            val parent = Files.createTempDirectory("perm-parent")
            val data = parent.resolve("nested/browser-storage")
            val server = startWiredTestServer(dataDirectory = data)
            try {
                postJson(server, "hello").first shouldBe 200
                withClue("the data directory itself and its new parents") {
                    PosixFilePermissions.toString(Files.getPosixFilePermissions(data)) shouldBe "rwx------"
                    PosixFilePermissions.toString(Files.getPosixFilePermissions(parent.resolve("nested"))) shouldBe
                        "rwx------"
                }
                looseEntries(data) shouldBe emptyList()
            } finally {
                server.stop()
            }
            looseEntries(data) shouldBe emptyList()
        }

        test("a pre-existing 0775/0664 tree is pulled down to owner-only at start").config(enabled = posix) {
            val data = Files.createTempDirectory("perm-existing")
            val shard = Files.createDirectories(data.resolve("blocks/ab"))
            val old = Files.write(shard.resolve("old.blk"), byteArrayOf(1, 2, 3))
            val other = Files.write(data.resolve("legacy-file"), byteArrayOf(9))
            for (d in listOf(data, data.resolve("blocks"), shard)) {
                Files.setPosixFilePermissions(d, PosixFilePermissions.fromString("rwxrwxr-x"))
            }
            for (f in listOf(old, other)) Files.setPosixFilePermissions(f, PosixFilePermissions.fromString("rw-rw-r--"))
            looseEntries(data).isEmpty() shouldBe false
            val server = startWiredTestServer(dataDirectory = data)
            try {
                looseEntries(data) shouldBe emptyList()
            } finally {
                server.stop()
            }
        }

        test("a restart keeps the directory owner-only, starts and still reads its data").config(enabled = posix) {
            val data = Files.createTempDirectory("perm-restart")
            val identity =
                net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
                    .generate()
            val first = startWiredTestServer(identity = identity, dataDirectory = data)
            try {
                postJson(first, "before restart").first shouldBe 200
            } finally {
                first.stop()
            }
            Files.setPosixFilePermissions(data, PosixFilePermissions.fromString("rwxrwxrwx"))
            val second = startWiredTestServer(identity = identity, dataDirectory = data)
            try {
                looseEntries(data) shouldBe emptyList()
                val (status, body) =
                    rawHttp(
                        second.boundPort,
                        "GET",
                        "/api/timeline?includeFiltered=true",
                        mapOf("Host" to "127.0.0.1:${second.boundPort}", "Sec-Fetch-Site" to "same-origin"),
                    )
                status shouldBe 200
                body.contains("before restart") shouldBe true
            } finally {
                second.stop()
            }
        }

        test(
            "the home root hardening never touches the account home (LAPISNET_HOME=\$HOME) and tightens a real Lapis home",
        ).config(
            enabled = posix,
        ) {
            val userHome = Files.createTempDirectory("fake-user-home")
            Files.setPosixFilePermissions(userHome, PosixFilePermissions.fromString("rwxr-xr-x"))
            hardenHomeRoot(userHome, userHome) shouldBe false
            PosixFilePermissions.toString(Files.getPosixFilePermissions(userHome)) shouldBe "rwxr-xr-x"

            val lapisHome = Files.createDirectory(userHome.resolve(".lapisnet"))
            val child = Files.createDirectory(lapisHome.resolve("child"))
            Files.setPosixFilePermissions(lapisHome, PosixFilePermissions.fromString("rwxrwxr-x"))
            Files.setPosixFilePermissions(child, PosixFilePermissions.fromString("rwxrwxr-x"))
            hardenHomeRoot(lapisHome, userHome) shouldBe true
            PosixFilePermissions.toString(Files.getPosixFilePermissions(lapisHome)) shouldBe "rwx------"
            // not recursive: the data directory is handled by BrowserServer.start
            PosixFilePermissions.toString(Files.getPosixFilePermissions(child)) shouldBe "rwxrwxr-x"

            // a symlink to the account home is recognised through toRealPath
            val link =
                Files.createSymbolicLink(
                    userHome.resolveSibling(userHome.fileName.toString() + "-link"),
                    userHome,
                )
            hardenHomeRoot(link, userHome) shouldBe false
        }

        test("the hardening logs counters only, never a path or the token").config(enabled = posix) {
            // the helper itself has no logger; the server-side log lines are built from counters (see hardenDataDirectory)
            val source =
                java.io.File("src/main/kotlin/net/lapisphilosophorum/lapisnet/browser/BrowserServer.kt").readText()
            val fn = source.substringAfter("internal fun hardenDataDirectory").substringBefore("\n}\n")
            fn shouldNotContain "dataDirectory}"
            fn shouldNotContain "\$dataDirectory"
            fn shouldNotContain ".hex"
        }
    })
