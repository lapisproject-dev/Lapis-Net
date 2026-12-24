package net.lapisphilosophorum.lapisnet.virtus

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.libp2p.core.PeerId
import io.libp2p.core.pubsub.ValidationResult
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.networking.GossipPubSub
import net.lapisphilosophorum.lapisnet.networking.LapisNode
import net.lapisphilosophorum.lapisnet.networking.deriveLibp2pPeerId
import net.lapisphilosophorum.lapisnet.storage.BlockDigestManifest
import net.lapisphilosophorum.lapisnet.storage.NabuStorage
import net.lapisphilosophorum.lapisnet.storage.blockDigest
import net.lapisphilosophorum.lapisnet.storage.rawBlockCid
import java.nio.file.Files
import java.nio.file.Path
import kotlin.time.Duration.Companion.seconds

private const val HEADER = "lapis-ltr-records v1"

private fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }

private fun manifestLines(path: Path): List<String> =
    if (Files.exists(path)) Files.readAllLines(path).filter { it.isNotBlank() }.drop(1) else emptyList()

private fun <T> withStorage(block: (NabuStorage, GossipPubSub, Path) -> T): T {
    val node = LapisNode.create(DualKeyIdentity.generate())
    node.start(bootstrapPeers = emptyList())
    try {
        val dir = Files.createTempDirectory("ltr-evict")
        val storage = NabuStorage.attach(node, dir)
        try {
            val pubsub = GossipPubSub.attach(node)
            try {
                return block(storage, pubsub, dir)
            } finally {
                runCatching { pubsub.stop() }
            }
        } finally {
            storage.stop()
        }
    } finally {
        node.stop()
    }
}

class LtrManifestEvictionTest :
    FunSpec({
        test("a stream of free unproven records does not lock out a later Lightning record (receive path)").config(
            timeout = 120.seconds,
        ) {
            withStorage { storage, _, dir ->
                val path = dir.resolve(LTR_INDEX_FILE)
                val manifest = BlockDigestManifest(path, HEADER, 16)
                val index = LtrRecordIndex(maxTracked = 100, maxPersisted = 4, maxUnverifiedOnChain = 2)
                val lines = LtrManifestLines(manifest, index::isPersistenceReserved, maxPending = 16, batch = 1)
                index.onEvicted = { lines.evicted(it) }
                val from: PeerId = DualKeyIdentity.generate().deriveLibp2pPeerId()

                // 10 x maxPersisted free records
                for (i in 1..40) {
                    val r = LtrTestRecords.onChain(i)
                    LtrGossip.onGossipMessage(
                        LtrRecordCodec.encode(r),
                        from,
                        storage,
                        index,
                        manifest,
                        lines = lines,
                    ) shouldBe
                        ValidationResult.Valid
                }
                val lightning = LtrTestRecords.lightning(100)
                val bytes = LtrRecordCodec.encode(lightning)
                LtrGossip.onGossipMessage(bytes, from, storage, index, manifest, lines = lines) shouldBe
                    ValidationResult.Valid

                // persisted and listed
                storage.getLocal(rawBlockCid(bytes)).shouldNotBeNull()
                val listed = manifestLines(path)
                (hex(blockDigest(bytes)) in listed) shouldBe true
                // header + the two tracked unproven records + the Lightning one, nothing stale
                listed.size shouldBe 3
                index.isPersistenceReserved(LtrTestRecords.id(lightning)) shouldBe true
                manifest.close()
            }
        }

        test(
            "attach wires the eviction listener: own announces, Lightning survives a restart, evicted records do not",
        ).config(
            timeout = 120.seconds,
        ) {
            val node = LapisNode.create(DualKeyIdentity.generate())
            node.start(bootstrapPeers = emptyList())
            try {
                val dir = Files.createTempDirectory("ltr-evict-attach")
                val storage = NabuStorage.attach(node, dir)
                val pubsub = GossipPubSub.attach(node)
                val path = dir.resolve(LTR_INDEX_FILE)
                val free = (1..30).map { LtrTestRecords.onChain(it) }
                val lightning = LtrTestRecords.lightning(200)
                val proof = lightning.proof as LightningProof
                try {
                    val index = LtrRecordIndex(maxTracked = 100, maxPersisted = 100, maxUnverifiedOnChain = 2)
                    val gossip = LtrGossip.attach(pubsub, storage, path, 8, index)
                    try {
                        free.forEach { gossip.announce(it) shouldBe true }
                        gossip.announce(lightning) shouldBe true
                    } finally {
                        gossip.stop()
                    }
                    // 8 lines would be full with 30 never-removed lines; the Lightning line must be on file
                    (hex(blockDigest(LtrRecordCodec.encode(lightning))) in manifestLines(path)) shouldBe true

                    val index2 = LtrRecordIndex(maxTracked = 100, maxPersisted = 100, maxUnverifiedOnChain = 10)
                    val gossip2 = LtrGossip.attach(pubsub, storage, path, 8, index2)
                    try {
                        index2.hasLightningPaymentBeenUsed(lightning.cid, lightning.viewId, proof.paymentHash) shouldBe
                            true
                        // replay of the same payment under a fresh nonce is refused after the restart
                        index2.canAccept(
                            LtrRecord.create(
                                net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
                                    .generate(),
                                lightning.cid,
                                lightning.viewId,
                                1000,
                                proof,
                            ),
                        ) shouldBe false
                        // only the last two free records (the ones still tracked) came back
                        val back = index2.onChainRecordsInOrder().map { it.contentId().toList() }.toSet()
                        back shouldBe free.takeLast(2).map { it.contentId().toList() }.toSet()
                    } finally {
                        gossip2.stop()
                    }
                } finally {
                    pubsub.stop()
                    storage.stop()
                }
            } finally {
                node.stop()
            }
        }

        test("a pending line whose record was received again before the flush keeps its line") {
            withStorage { _, _, dir ->
                val path = dir.resolve(LTR_INDEX_FILE)
                val manifest = BlockDigestManifest(path, HEADER, 16)
                val record = LtrTestRecords.onChain(1)
                val bytes = LtrRecordCodec.encode(record)
                var reserved = false
                val lines = LtrManifestLines(manifest, { reserved }, maxPending = 16, batch = 100)
                lines.append(bytes, own = false) shouldBe true
                lines.evicted(record)
                lines.pendingCount() shouldBe 1
                reserved = true // received again, re-reserved
                lines.flush() shouldBe 0
                (hex(blockDigest(bytes)) in manifestLines(path)) shouldBe true
                // evicted for good this time
                reserved = false
                lines.evicted(record)
                lines.flush() shouldBe 1
                manifestLines(path) shouldBe emptyList()
                manifest.close()
            }
        }

        test("a full manifest is relieved by pending lines before the append gives up") {
            withStorage { _, _, dir ->
                val path = dir.resolve(LTR_INDEX_FILE)
                val manifest = BlockDigestManifest(path, HEADER, 8)
                val lines = LtrManifestLines(manifest, { false }, maxPending = 8, batch = 100)
                val records = (1..7).map { LtrTestRecords.onChain(it) }
                records.forEach { lines.append(LtrRecordCodec.encode(it), own = false) shouldBe true }
                val extra = LtrRecordCodec.encode(LtrTestRecords.onChain(50))
                // the foreign-line cap (7 of 8) is reached; nothing pending: refused
                lines.append(extra, own = false) shouldBe false
                lines.evicted(records[0])
                lines.append(extra, own = false) shouldBe true
                manifest.close()
            }
        }

        test("the canonical encoding is what decode accepts: encode(decode(b)) equals b") {
            val b = LtrRecordCodec.encode(LtrTestRecords.onChain(3))
            LtrRecordCodec.encode(LtrRecordCodec.decode(b)).contentEquals(b) shouldBe true
        }
    })
