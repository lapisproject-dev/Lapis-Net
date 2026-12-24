@file:OptIn(net.lapisphilosophorum.lapisnet.onion.ExperimentalOnionApi::class)

package net.lapisphilosophorum.lapisnet.cli

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.libp2p.core.multiformats.Multiaddr
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.networking.config.NodeWiringOptions
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.attribute.PosixFilePermission
import java.nio.file.attribute.PosixFilePermissions
import kotlin.time.Duration.Companion.seconds

private val LOOSE =
    setOf(
        PosixFilePermission.GROUP_READ,
        PosixFilePermission.GROUP_WRITE,
        PosixFilePermission.GROUP_EXECUTE,
        PosixFilePermission.OTHERS_READ,
        PosixFilePermission.OTHERS_WRITE,
        PosixFilePermission.OTHERS_EXECUTE,
    )

/** Local-API hardening: the headless node also keeps its data directory owner-only and pulls a loose one down at start. */
class HeadlessNodeDataDirPermissionsTest :
    FunSpec({
        val posix =
            java.nio.file.FileSystems
                .getDefault()
                .supportedFileAttributeViews()
                .contains("posix")

        test("a fresh nested data directory is 0700 and a loose existing tree is tightened").config(
            enabled = posix,
            timeout = 90.seconds,
        ) {
            val base = Files.createTempDirectory("headless-perm")
            val data = base.resolve("a/b/data")
            // pre-create a loose tree with a loose file, as an older version would have left it
            Files.createDirectories(data.resolve("blocks/ab"))
            val old = Files.write(data.resolve("blocks/ab/old.blk"), byteArrayOf(1))
            for (d in listOf(data, data.resolve("blocks"), data.resolve("blocks/ab"))) {
                Files.setPosixFilePermissions(d, PosixFilePermissions.fromString("rwxrwxr-x"))
            }
            Files.setPosixFilePermissions(old, PosixFilePermissions.fromString("rw-rw-r--"))

            val node =
                HeadlessNode.start(
                    options = NodeWiringOptions(),
                    identity = DualKeyIdentity.generate(),
                    bootstrapPeers = emptyList(),
                    listenAddress = Multiaddr("/ip4/127.0.0.1/tcp/0"),
                    dataDirectory = data,
                    onionKeyPassphrase = { null },
                )
            try {
                val loose =
                    Files.walk(data).use { stream ->
                        stream
                            .filter {
                                Files.isDirectory(it, LinkOption.NOFOLLOW_LINKS) ||
                                    Files.isRegularFile(it, LinkOption.NOFOLLOW_LINKS)
                            }.filter {
                                Files.getPosixFilePermissions(it, LinkOption.NOFOLLOW_LINKS).any { p ->
                                    p in LOOSE
                                }
                            }.toList()
                    }
                loose shouldBe emptyList()
            } finally {
                node.stop()
            }
        }

        test("a missing data directory is created owner-only together with its parents").config(
            enabled = posix,
            timeout = 90.seconds,
        ) {
            val base = Files.createTempDirectory("headless-perm-new")
            val data = base.resolve("x/y/data")
            val node =
                HeadlessNode.start(
                    options = NodeWiringOptions(),
                    identity = DualKeyIdentity.generate(),
                    bootstrapPeers = emptyList(),
                    listenAddress = Multiaddr("/ip4/127.0.0.1/tcp/0"),
                    dataDirectory = data,
                    onionKeyPassphrase = { null },
                )
            try {
                for (d in listOf(base.resolve("x"), base.resolve("x/y"), data)) {
                    PosixFilePermissions.toString(Files.getPosixFilePermissions(d)) shouldBe "rwx------"
                }
            } finally {
                node.stop()
            }
        }
    })
