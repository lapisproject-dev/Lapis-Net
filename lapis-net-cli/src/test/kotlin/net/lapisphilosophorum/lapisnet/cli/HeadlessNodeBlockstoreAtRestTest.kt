@file:OptIn(net.lapisphilosophorum.lapisnet.onion.ExperimentalOnionApi::class)

package net.lapisphilosophorum.lapisnet.cli

import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.booleans.shouldBeFalse
import io.kotest.matchers.booleans.shouldBeTrue
import io.kotest.matchers.shouldBe
import io.libp2p.core.multiformats.Multiaddr
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.networking.config.NodeWiringOptions
import net.lapisphilosophorum.lapisnet.storage.NabuStorageException
import java.nio.file.Files
import java.nio.file.Path
import kotlin.time.Duration.Companion.seconds

private fun startNode(
    identity: DualKeyIdentity,
    dataDirectory: Path,
): HeadlessNode =
    HeadlessNode.start(
        options = NodeWiringOptions(),
        identity = identity,
        bootstrapPeers = emptyList(),
        listenAddress = Multiaddr("/ip4/127.0.0.1/tcp/0"),
        dataDirectory = dataDirectory,
        onionKeyPassphrase = { null },
    )

private fun containsBytes(
    haystack: ByteArray,
    needle: ByteArray,
): Boolean {
    outer@ for (i in 0..haystack.size - needle.size) {
        for (j in needle.indices) if (haystack[i + j] != needle[j]) continue@outer
        return true
    }
    return false
}

/** The headless node (relay) encrypts its blockstore with its identity, like the browser node. */
class HeadlessNodeBlockstoreAtRestTest :
    FunSpec({
        test("a block put into a headless node is ciphertext on disk, readable after a restart").config(
            timeout = 90.seconds,
        ) {
            val identity = DualKeyIdentity.generate()
            val dir = Files.createTempDirectory("headless-at-rest")
            val payload = "HEADLESS-PLAINTEXT-MARKER".toByteArray()
            val first = startNode(identity, dir)
            val cid =
                try {
                    first.storage.put(payload)
                } finally {
                    first.stop()
                }
            val files =
                Files.walk(dir.resolve("blocks")).use { stream ->
                    stream.filter { Files.isRegularFile(it) }.map { Files.readAllBytes(it) }.toList()
                }
            files.isNotEmpty().shouldBeTrue()
            files.any { containsBytes(it, payload) }.shouldBeFalse()
            files.all { String(it, 0, 4, Charsets.US_ASCII) == "LNBK" }.shouldBeTrue()

            val second = startNode(identity, dir)
            try {
                second.storage.getLocal(cid) shouldBe payload
            } finally {
                second.stop()
            }
            shouldThrow<NabuStorageException> { startNode(DualKeyIdentity.generate(), dir) }
        }
    })
