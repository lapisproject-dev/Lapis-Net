package net.lapisphilosophorum.lapisnet.storage

import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.booleans.shouldBeFalse
import io.kotest.matchers.booleans.shouldBeTrue
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.libp2p.core.PeerInfo
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.networking.LapisNode
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.time.Duration
import kotlin.time.Duration.Companion.seconds

private fun allFileBytes(vararg roots: Path): List<ByteArray> =
    roots.flatMap { root ->
        Files.walk(root).use { stream ->
            stream.filter { Files.isRegularFile(it) }.map { Files.readAllBytes(it) }.toList()
        }
    }

private fun contains(
    haystack: ByteArray,
    needle: ByteArray,
): Boolean {
    outer@ for (i in 0..haystack.size - needle.size) {
        for (j in needle.indices) if (haystack[i + j] != needle[j]) continue@outer
        return true
    }
    return false
}

/** NabuStorage with an identity: the blocks of both stores are ciphertext on disk, and everything else is as before. */
class NabuStorageAtRestTest :
    FunSpec({
        test("put, putUnserved, getLocal and isServed behave as before; the disk holds no plaintext").config(
            timeout = 60.seconds,
        ) {
            val identity = DualKeyIdentity.generate()
            val node = LapisNode.create(identity)
            node.start(bootstrapPeers = emptyList())
            try {
                val dir = Files.createTempDirectory("nabu-at-rest").resolve("data")
                Files.createDirectories(dir)
                val storage = NabuStorage.attach(node, dir, atRestIdentity = identity)
                val served = "SERVED-PLAINTEXT-MARKER".toByteArray()
                val hidden = "UNSERVED-PLAINTEXT-MARKER".toByteArray()
                val cid = storage.put(served)
                val hiddenCid = storage.putUnserved(hidden)

                storage.getLocal(cid) shouldBe served
                storage.getLocal(hiddenCid) shouldBe hidden
                storage.isServed(cid).shouldBeTrue()
                storage.isServed(hiddenCid).shouldBeFalse()

                val privateDir = dir.resolveSibling(dir.fileName.toString() + "-private")
                val files = allFileBytes(dir, privateDir)
                files.none { contains(it, "PLAINTEXT-MARKER".toByteArray()) }.shouldBeTrue()
                files.any { it.size > 4 && String(it, 0, 4, Charsets.US_ASCII) == "LNBK" }.shouldBeTrue()
                storage.stop()
            } finally {
                runCatching { node.stop() }
            }
        }

        test("a restart with the same identity reads everything; another identity cannot attach").config(
            timeout = 60.seconds,
        ) {
            val identity = DualKeyIdentity.generate()
            val dir = Files.createTempDirectory("nabu-at-rest-restart").resolve("data")
            Files.createDirectories(dir)
            val payload = "survives a restart".toByteArray()
            val hidden = "unserved survives too".toByteArray()
            val first = LapisNode.create(identity)
            first.start(bootstrapPeers = emptyList())
            val (cid, hiddenCid) =
                try {
                    val storage = NabuStorage.attach(first, dir, atRestIdentity = identity)
                    val pair = storage.put(payload) to storage.putUnserved(hidden)
                    storage.stop()
                    pair
                } finally {
                    runCatching { first.stop() }
                }
            val second = LapisNode.create(identity)
            second.start(bootstrapPeers = emptyList())
            try {
                val storage = NabuStorage.attach(second, dir, atRestIdentity = identity)
                storage.getLocal(cid) shouldBe payload
                storage.getLocal(hiddenCid) shouldBe hidden
                storage.stop()
            } finally {
                runCatching { second.stop() }
            }
            val other = DualKeyIdentity.generate()
            val third = LapisNode.create(other)
            third.start(bootstrapPeers = emptyList())
            try {
                shouldThrow<NabuStorageException> { NabuStorage.attach(third, dir, atRestIdentity = other) }
            } finally {
                runCatching { third.stop() }
            }
        }

        test("blocks written by the plain store are served after attaching with an identity and then migrated").config(
            timeout = 60.seconds,
        ) {
            val identity = DualKeyIdentity.generate()
            val dir = Files.createTempDirectory("nabu-at-rest-legacy").resolve("data")
            Files.createDirectories(dir)
            val payload = "LEGACY-ON-DISK-MARKER".toByteArray()
            val plainNode = LapisNode.create(identity)
            plainNode.start(bootstrapPeers = emptyList())
            val cid =
                try {
                    val plain = NabuStorage.attach(plainNode, dir)
                    plain.put(payload).also { plain.stop() }
                } finally {
                    runCatching { plainNode.stop() }
                }
            allFileBytes(dir).any { contains(it, payload) }.shouldBeTrue()
            val node = LapisNode.create(identity)
            node.start(bootstrapPeers = emptyList())
            try {
                val storage = NabuStorage.attach(node, dir, atRestIdentity = identity)
                storage.getLocal(cid) shouldBe payload
                val deadline = System.nanoTime() + 30_000_000_000L
                while (allFileBytes(dir).any { contains(it, payload) } && System.nanoTime() < deadline) Thread.sleep(50)
                allFileBytes(dir).none { contains(it, payload) }.shouldBeTrue()
                storage.getLocal(cid) shouldBe payload
                storage.stop()
            } finally {
                runCatching { node.stop() }
            }
        }

        test("a write failure on the encrypting store is a NabuStorageException like on the plain one").config(
            timeout = 60.seconds,
        ) {
            val identity = DualKeyIdentity.generate()
            val node = LapisNode.create(identity)
            node.start(bootstrapPeers = emptyList())
            try {
                val dir = Files.createTempDirectory("nabu-at-rest-funnel").resolve("data")
                Files.createDirectories(dir)
                val storage = NabuStorage.attach(node, dir, atRestIdentity = identity)
                val blocks = dir.resolve("blocks")
                if ("posix" !in blocks.fileSystem.supportedFileAttributeViews()) return@config
                Files.setPosixFilePermissions(blocks, PosixFilePermissions.fromString("r-xr-xr-x"))
                try {
                    if (Files.isWritable(blocks)) return@config // running as root
                    val exception = shouldThrow<NabuStorageException> { storage.put("must fail".toByteArray()) }
                    exception.message shouldBe "failed to put block"
                    exception.cause.shouldNotBeNull()
                } finally {
                    Files.setPosixFilePermissions(blocks, PosixFilePermissions.fromString("rwxr-xr-x"))
                }
            } finally {
                runCatching { node.stop() }
            }
        }

        test("two encrypting nodes: Bitswap and the DHT hand out plaintext, both disks hold ciphertext").config(
            timeout = 60.seconds,
        ) {
            val identityA = DualKeyIdentity.generate()
            val identityB = DualKeyIdentity.generate()
            val nodeA = LapisNode.create(identityA)
            val nodeB = LapisNode.create(identityB)
            try {
                nodeA.start(bootstrapPeers = emptyList())
                nodeB.start(bootstrapPeers = emptyList())
                nodeA.connect(PeerInfo(nodeB.peerId, nodeB.listenAddresses()))
                val dirA = Files.createTempDirectory("nabu-at-rest-a")
                val dirB = Files.createTempDirectory("nabu-at-rest-b")
                val storageA = NabuStorage.attach(nodeA, dirA, atRestIdentity = identityA)
                val storageB = NabuStorage.attach(nodeB, dirB, atRestIdentity = identityB)
                storageB.registerPeerAddress(nodeA.listenAddresses().first().withP2P(nodeA.peerId))

                val payload = "WIRE-BYTES-MARKER fetched by cid".toByteArray()
                val cid = storageA.put(payload)
                storageB.get(cid, peers = setOf(nodeA.peerId), timeout = Duration.ofSeconds(15)) shouldBe payload
                storageB.getLocal(cid) shouldBe payload
                allFileBytes(dirA, dirB).none { contains(it, "WIRE-BYTES-MARKER".toByteArray()) }.shouldBeTrue()
                storageB.isServed(cid).shouldBeTrue()
                storageA.stop()
                storageB.stop()
            } finally {
                runCatching { nodeA.stop() }
                runCatching { nodeB.stop() }
            }
        }

        test("an unserved block is not served over Bitswap even when the stores encrypt").config(timeout = 60.seconds) {
            val identityA = DualKeyIdentity.generate()
            val identityB = DualKeyIdentity.generate()
            val nodeA = LapisNode.create(identityA)
            val nodeB = LapisNode.create(identityB)
            try {
                nodeA.start(bootstrapPeers = emptyList())
                nodeB.start(bootstrapPeers = emptyList())
                nodeA.connect(PeerInfo(nodeB.peerId, nodeB.listenAddresses()))
                val storageA =
                    NabuStorage.attach(
                        nodeA,
                        Files.createTempDirectory("nabu-at-rest-ua"),
                        atRestIdentity = identityA,
                    )
                val storageB =
                    NabuStorage.attach(
                        nodeB,
                        Files.createTempDirectory("nabu-at-rest-ub"),
                        atRestIdentity = identityB,
                    )
                storageB.registerPeerAddress(nodeA.listenAddresses().first().withP2P(nodeA.peerId))
                val secretCid = storageA.putUnserved("received over a circuit".toByteArray())
                val servedCid = storageA.put("public block".toByteArray())
                storageB.get(servedCid, peers = setOf(nodeA.peerId), timeout = Duration.ofSeconds(15)).shouldNotBeNull()
                storageB.get(secretCid, peers = setOf(nodeA.peerId), timeout = Duration.ofSeconds(3)).shouldBeNull()
            } finally {
                runCatching { nodeA.stop() }
                runCatching { nodeB.stop() }
            }
        }

        test("after stop() the encrypting blockstore refuses reads with a NabuStorageException").config(
            timeout = 60.seconds,
        ) {
            val identity = DualKeyIdentity.generate()
            val node = LapisNode.create(identity)
            node.start(bootstrapPeers = emptyList())
            try {
                val storage =
                    NabuStorage.attach(
                        node,
                        Files.createTempDirectory("nabu-at-rest-stop"),
                        atRestIdentity = identity,
                    )
                val cid = storage.put("before stop".toByteArray())
                storage.stop()
                shouldThrow<NabuStorageException> { storage.getLocal(cid) }
            } finally {
                runCatching { node.stop() }
            }
        }
    })
