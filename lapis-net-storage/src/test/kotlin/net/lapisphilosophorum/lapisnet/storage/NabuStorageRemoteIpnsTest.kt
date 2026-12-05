package net.lapisphilosophorum.lapisnet.storage

import io.ipfs.cid.Cid
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.shouldBe
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.networking.LapisNode
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.time.Instant
import java.util.concurrent.CopyOnWriteArrayList

/** Serves the next scripted answer for IPNS names and records the minimum sequence each call carried. */
private class ScriptedIpnsSource : RemoteContentSource {
    val answers = ArrayDeque<ByteArray?>()
    val minSequences = CopyOnWriteArrayList<Long>()

    override fun fetchBlock(
        cid: Cid,
        maxBytes: Int,
        timeout: Duration,
    ): ByteArray? = null

    override fun resolveIpnsRecord(
        name: ByteArray,
        timeout: Duration,
    ): ByteArray? = resolveIpnsRecord(name, timeout, -1L)

    override fun resolveIpnsRecord(
        name: ByteArray,
        timeout: Duration,
        minSequence: Long,
    ): ByteArray? {
        minSequences += minSequence
        return synchronized(answers) { answers.removeFirstOrNull() }
    }
}

/** Wave Q18: the rollback guard of a LOCAL_ONLY storage resolving IPNS through a remote source. */
class NabuStorageRemoteIpnsTest :
    FunSpec({
        fun localOnly(source: RemoteContentSource): Pair<LapisNode, NabuStorage> {
            val node = LapisNode.create(DualKeyIdentity.generate(), mdnsEnabled = false).also { it.start() }
            val storage =
                NabuStorage.attach(
                    node,
                    Files.createTempDirectory("q18-local-only"),
                    networkMode = StorageNetworkMode.LOCAL_ONLY,
                    remote = source,
                )
            return node to storage
        }

        val timeout = Duration.ofSeconds(5)

        test("happy path: sequence 1, then sequence 2, both delivered") {
            val id = IpnsIdentity.generate()
            val source = ScriptedIpnsSource()
            source.answers += id.record("v1".toByteArray(), sequence = 1)
            source.answers += id.record("v2".toByteArray(), sequence = 2)
            val (node, storage) = localOnly(source)
            try {
                storage.resolveIpnsValue(id.peerId, timeout)?.sequence shouldBe 1L
                storage.resolveIpnsValue(id.peerId, timeout)?.sequence shouldBe 2L
                source.minSequences.toList() shouldContainExactly listOf(-1L, 1L)
                storage.remoteIpnsRollbackRejected shouldBe 0L
            } finally {
                node.stop()
            }
        }

        test("rollback: an older record after a newer one is replaced by the newer one and counted") {
            val id = IpnsIdentity.generate()
            val source = ScriptedIpnsSource()
            source.answers += id.record("v2".toByteArray(), sequence = 2)
            source.answers += id.record("v1".toByteArray(), sequence = 1)
            val (node, storage) = localOnly(source)
            try {
                storage.resolveIpnsValue(id.peerId, timeout)?.sequence shouldBe 2L
                val again = storage.resolveIpnsValue(id.peerId, timeout)
                again?.sequence shouldBe 2L
                again?.value?.decodeToString() shouldBe "v2"
                storage.remoteIpnsRollbackRejected shouldBe 1L
                source.minSequences.last() shouldBe 2L
            } finally {
                node.stop()
            }
        }

        test("the same record again is no rollback") {
            val id = IpnsIdentity.generate()
            val raw = id.record(sequence = 4)
            val source = ScriptedIpnsSource()
            source.answers += raw
            source.answers += raw
            val (node, storage) = localOnly(source)
            try {
                storage.resolveIpnsValue(id.peerId, timeout)?.sequence shouldBe 4L
                storage.resolveIpnsValue(id.peerId, timeout)?.sequence shouldBe 4L
                storage.remoteIpnsRollbackRejected shouldBe 0L
            } finally {
                node.stop()
            }
        }

        test("a wrong signature, a foreign publisher and an expired record give null and leave the high-water alone") {
            val id = IpnsIdentity.generate()
            val other = IpnsIdentity.generate()
            val source = ScriptedIpnsSource()
            source.answers += id.record("v3".toByteArray(), sequence = 3)
            val forged = id.record(sequence = 9).also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }
            source.answers += forged
            source.answers += other.record(sequence = 9)
            source.answers += id.record(sequence = 9, notValidAfter = Instant.now().minus(Duration.ofDays(1)))
            source.answers += id.record("v4".toByteArray(), sequence = 4)
            val (node, storage) = localOnly(source)
            try {
                storage.resolveIpnsValue(id.peerId, timeout)?.sequence shouldBe 3L
                storage.resolveIpnsValue(id.peerId, timeout).shouldBeNull()
                storage.resolveIpnsValue(id.peerId, timeout).shouldBeNull()
                storage.resolveIpnsValue(id.peerId, timeout).shouldBeNull()
                // the mark is still sequence 3: the next call asks for it and takes the newer record
                storage.resolveIpnsValue(id.peerId, timeout)?.sequence shouldBe 4L
                source.minSequences.toList() shouldContainExactly listOf(-1L, 3L, 3L, 3L, 3L)
                storage.remoteIpnsRollbackRejected shouldBe 0L
            } finally {
                node.stop()
            }
        }

        test("NOT_FOUND gives null even when a record was seen before (no positive cache, Q18-C)") {
            val id = IpnsIdentity.generate()
            val source = ScriptedIpnsSource()
            source.answers += id.record(sequence = 2)
            source.answers += null
            val (node, storage) = localOnly(source)
            try {
                storage.resolveIpnsValue(id.peerId, timeout)?.sequence shouldBe 2L
                storage.resolveIpnsValue(id.peerId, timeout).shouldBeNull()
            } finally {
                node.stop()
            }
        }

        test("stop clears the high-water mark") {
            val id = IpnsIdentity.generate()
            val source = ScriptedIpnsSource()
            source.answers += id.record(sequence = 2)
            val (node, storage) = localOnly(source)
            try {
                storage.resolveIpnsValue(id.peerId, timeout)?.sequence shouldBe 2L
                storage.remoteIpnsHighWaterSizeForTest() shouldBe 1
                storage.stop()
                storage.remoteIpnsHighWaterSizeForTest() shouldBe 0
            } finally {
                node.stop()
            }
        }

        fun persistent(
            source: RemoteContentSource,
            directory: Path,
            identity: DualKeyIdentity,
            mode: StorageNetworkMode = StorageNetworkMode.LOCAL_ONLY,
        ): Pair<LapisNode, NabuStorage> {
            val node = LapisNode.create(identity, mdnsEnabled = false).also { it.start() }
            val storage =
                NabuStorage.attach(
                    node,
                    directory,
                    networkMode = mode,
                    remote = source,
                    ipnsHighWaterStore =
                        EncryptedFileIpnsHighWaterStore(
                            directory.resolve("onion").resolve(IPNS_HIGH_WATER_FILE),
                            identity,
                        ),
                )
            return node to storage
        }

        test("Q18-E: the mark survives a restart and rejects an older record without a new network action") {
            val directory = Files.createTempDirectory("q18e-restart")
            val identity = DualKeyIdentity.generate()
            val id = IpnsIdentity.generate()
            val first = ScriptedIpnsSource()
            first.answers += id.record("v5".toByteArray(), sequence = 5)
            val (node1, storage1) = persistent(first, directory, identity)
            try {
                storage1.persistsIpnsHighWater shouldBe true
                storage1.resolveIpnsValue(id.peerId, timeout)?.sequence shouldBe 5L
                storage1.stop()
            } finally {
                node1.stop()
            }
            val second = ScriptedIpnsSource()
            second.answers += id.record("v3".toByteArray(), sequence = 3)
            second.answers += id.record("v7".toByteArray(), sequence = 7)
            val (node2, storage2) = persistent(second, directory, identity)
            try {
                storage2.resolveIpnsValue(id.peerId, timeout).shouldBeNull()
                storage2.remoteIpnsRollbackRejected shouldBe 1L
                second.minSequences.toList() shouldContainExactly listOf(5L)
                storage2.resolveIpnsValue(id.peerId, timeout)?.sequence shouldBe 7L
                second.minSequences.toList() shouldContainExactly listOf(5L, 5L)
                storage2.stop()
            } finally {
                node2.stop()
            }
            val third = ScriptedIpnsSource()
            third.answers += null
            val (node3, storage3) = persistent(third, directory, identity)
            try {
                storage3.resolveIpnsValue(id.peerId, timeout).shouldBeNull()
                third.minSequences.toList() shouldContainExactly listOf(7L)
            } finally {
                storage3.stop()
                node3.stop()
            }
        }

        test("Q18-E: network mode never uses the store and writes no file") {
            val directory = Files.createTempDirectory("q18e-network")
            val (node, storage) =
                persistent(ScriptedIpnsSource(), directory, DualKeyIdentity.generate(), StorageNetworkMode.NETWORK)
            try {
                storage.persistsIpnsHighWater shouldBe false
                storage.stop()
                Files.exists(directory.resolve("onion")) shouldBe false
            } finally {
                node.stop()
            }
        }
    })
