package net.lapisphilosophorum.lapisnet.trust

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.shouldBe
import io.libp2p.core.pubsub.ValidationResult
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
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

private const val HEADER = "lapis-veritas-grants v1"
private const val MAX = VeritasGrantIndex.MAX_PERSISTED_GRANTS

private fun mk(): VeritasGrant =
    VeritasGrant.create(Secp256k1KeyPair.generate(), Secp256k1KeyPair.generate().publicKey, trustMicros = 500_000)

private fun enc(item: VeritasGrant): ByteArray = VeritasGrantCodec.encode(item)

private fun announce(
    gossip: VeritasGossip,
    item: VeritasGrant,
) {
    gossip.announce(item)
}

private fun snapshot(gossip: VeritasGossip): Set<List<Byte>> = gossip.currentGrants().map { enc(it).toList() }.toSet()

private fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }

/** One "process" on [dir]: node, storage, pubsub, gossip with the manifest file of the data directory. */
private fun <T> session(
    dir: Path,
    maxEntries: Int = MAX,
    index: VeritasGrantIndex = VeritasGrantIndex(),
    block: (NabuStorage, VeritasGossip) -> T,
): T {
    val node = LapisNode.create(DualKeyIdentity.generate())
    node.start(bootstrapPeers = emptyList())
    try {
        val storage = NabuStorage.attach(node, dir)
        try {
            val pubsub = GossipPubSub.attach(node)
            try {
                val gossip = VeritasGossip.attach(pubsub, storage, dir.resolve(VERITAS_INDEX_FILE), maxEntries, index)
                try {
                    return block(storage, gossip)
                } finally {
                    gossip.stop()
                }
            } finally {
                pubsub.stop()
            }
        } finally {
            storage.stop()
        }
    } finally {
        node.stop()
    }
}

/** What a gossip delivery does, including the manifest entry; uses its own index and manifest handle. */
private fun receive(
    dir: Path,
    storage: NabuStorage,
    bytes: ByteArray,
    index: VeritasGrantIndex = VeritasGrantIndex(),
): ValidationResult {
    val manifest = BlockDigestManifest(dir.resolve(VERITAS_INDEX_FILE), HEADER, MAX)
    try {
        return VeritasGossip.onGossipMessage(
            bytes,
            DualKeyIdentity.generate().deriveLibp2pPeerId(),
            storage,
            index,
            manifest,
        )
    } finally {
        manifest.close()
    }
}

private fun lines(dir: Path): List<String> = Files.readAllLines(dir.resolve(VERITAS_INDEX_FILE))

/** Finds the block file holding exactly [bytes] below [dir]. */
private fun blockFile(
    dir: Path,
    bytes: ByteArray,
): Path =
    Files
        .walk(dir)
        .use { paths ->
            paths.filter { Files.isRegularFile(it) && Files.size(it) == bytes.size.toLong() }.toList()
        }.single { Files.readAllBytes(it).contentEquals(bytes) }

class VeritasGossipRestartTest :
    FunSpec({
        test("own and gossiped entries are back after a restart, in both views").config(timeout = 90.seconds) {
            val dir = Files.createTempDirectory("r1-happy")
            val own = mk()
            val other = mk()
            var before = emptySet<List<Byte>>()
            session(dir) { storage, gossip ->
                announce(gossip, own)
                receive(dir, storage, enc(other)) shouldBe ValidationResult.Valid
            }
            session(dir) { _, gossip ->
                before = snapshot(gossip)
            }
            before shouldBe setOf(enc(own).toList(), enc(other).toList())
            session(dir) { _, gossip -> snapshot(gossip) shouldBe before }
            // restarts do not grow the file: header plus two entries
            lines(dir).size shouldBe 3
        }

        test("Veritas grants never expire: an old manifest and old blocks are restored in full (wave R3)").config(
            timeout = 90.seconds,
        ) {
            // a VeritasGrant has no signed time, so nothing can age it; the manifest's own age does not matter either
            val dir = Files.createTempDirectory("r3-veritas-no-expiry")
            val items = List(3) { mk() }
            session(dir) { _, gossip -> items.forEach { announce(gossip, it) } }
            val oneEpochSecond =
                java.nio.file.attribute.FileTime
                    .fromMillis(1_000)
            Files.setLastModifiedTime(dir.resolve(VERITAS_INDEX_FILE), oneEpochSecond)
            session(dir) { _, gossip -> snapshot(gossip) shouldBe items.map { enc(it).toList() }.toSet() }
            lines(dir).size shouldBe 4
        }

        test("Veritas grants survive a local clock that jumped backwards (wave R4)").config(timeout = 90.seconds) {
            // the manifest looks written ten years "after now", as it does when the clock was set back
            val dir = Files.createTempDirectory("r4-veritas-clock-back")
            val items = List(3) { mk() }
            session(dir) { _, gossip -> items.forEach { announce(gossip, it) } }
            val tenYearsAhead =
                java.nio.file.attribute.FileTime
                    .fromMillis(System.currentTimeMillis() + 315_360_000_000L)
            Files.setLastModifiedTime(dir.resolve(VERITAS_INDEX_FILE), tenYearsAhead)
            val before = lines(dir)
            session(dir) { _, gossip -> snapshot(gossip) shouldBe items.map { enc(it).toList() }.toSet() }
            lines(dir) shouldBe before
        }

        test("tampered entries are skipped and compacted away").config(timeout = 90.seconds) {
            val dir = Files.createTempDirectory("r1-tamper")
            val good = mk()
            val swapped = mk()
            session(dir) { storage, gossip ->
                announce(gossip, good)
                val manifest = BlockDigestManifest(dir.resolve(VERITAS_INDEX_FILE), HEADER, MAX)
                manifest.load()
                // a broken signature, stored under its own (correct) CID
                val forged = enc(mk())
                forged[forged.size - 1] = (forged[forged.size - 1] + 1).toByte()
                storage.put(forged)
                manifest.append(blockDigest(forged))
                // garbage that does not decode
                val garbage = ByteArray(300) { 7 }
                storage.put(garbage)
                manifest.append(blockDigest(garbage))
                // not stored at all
                manifest.append(blockDigest("never stored".toByteArray()))
                // stored, then the block file replaced by other (validly signed) bytes of the same size
                val original = enc(swapped)
                storage.put(original)
                manifest.append(blockDigest(original))
                val replacement = enc(mk())
                replacement.size shouldBe original.size
                Files.write(blockFile(dir, original), replacement)
                manifest.close()
            }
            session(dir) { _, gossip -> snapshot(gossip) shouldBe setOf(enc(good).toList()) }
            lines(dir) shouldBe listOf(HEADER, hex(blockDigest(enc(good))))
        }

        test("a file of an unknown version is neither read nor changed").config(timeout = 90.seconds) {
            val dir = Files.createTempDirectory("r1-foreign")
            val item = mk()
            session(dir) { storage, _ -> storage.put(enc(item)) }
            val foreign = "${HEADER.dropLast(2)} v2\n${hex(blockDigest(enc(item)))}\n".toByteArray()
            Files.write(dir.resolve(VERITAS_INDEX_FILE), foreign)
            session(dir) { storage, gossip ->
                snapshot(gossip).shouldBeEmpty()
                announce(gossip, mk())
                receive(dir, storage, enc(mk())) shouldBe ValidationResult.Valid
            }
            Files.readAllBytes(dir.resolve(VERITAS_INDEX_FILE)).contentEquals(foreign) shouldBe true
        }

        test("the entry cap holds across restarts, also for the persistence reservation").config(timeout = 90.seconds) {
            val dir = Files.createTempDirectory("r1-cap")
            val items = List(4) { mk() }
            session(dir, maxEntries = 3) { _, gossip -> items.forEach { announce(gossip, it) } }
            // the fourth one is stored, but not listed
            lines(dir).size shouldBe 4
            val fresh = mk()
            val capped = VeritasGrantIndex(MAX, 3)
            session(dir, maxEntries = 3, index = capped) { storage, gossip ->
                snapshot(gossip) shouldBe items.take(3).map { enc(it).toList() }.toSet()
                // the persistence cap of 3 is used up by the restored entries: a new foreign entry is propagated
                // and tracked, but not durably stored here
                receive(dir, storage, enc(fresh), index = capped) shouldBe ValidationResult.Valid
                storage.getLocal(rawBlockCid(enc(fresh))).shouldBeNull()
            }
        }

        test("a missing block is dropped and gone from the file after the restart").config(timeout = 90.seconds) {
            val dir = Files.createTempDirectory("r1-missing")
            val kept = mk()
            session(dir) { _, gossip -> announce(gossip, kept) }
            val manifest = BlockDigestManifest(dir.resolve(VERITAS_INDEX_FILE), HEADER, MAX)
            manifest.load()
            manifest.append(blockDigest("gone".toByteArray()))
            manifest.close()
            lines(dir).size shouldBe 3
            session(dir) { _, gossip ->
                snapshot(gossip) shouldBe setOf(enc(kept).toList())
                announce(gossip, mk())
            }
            session(dir) { _, gossip -> snapshot(gossip).size shouldBe 2 }
            lines(dir).size shouldBe 3
        }

        test("an unreadable manifest never prevents the start").config(timeout = 90.seconds) {
            val dir = Files.createTempDirectory("r1-broken")
            Files.createDirectory(dir.resolve(VERITAS_INDEX_FILE))
            session(dir) { _, gossip ->
                snapshot(gossip).shouldBeEmpty()
                announce(gossip, mk())
                snapshot(gossip).size shouldBe 1
            }
        }

        test("2000 grants are restored (start cost is logged)").config(timeout = 300.seconds) {
            val dir = Files.createTempDirectory("r1-2000")
            session(dir) { _, gossip -> repeat(2000) { announce(gossip, mk()) } }
            val started = System.nanoTime()
            session(dir) { _, gossip ->
                val millis = (System.nanoTime() - started) / 1_000_000
                println("R1-MEASURE restart with 2000 Veritas grants took $millis ms (node start included)")
                snapshot(gossip).size shouldBe 2000
            }
        }

        test(
            "a revoked chain resolves to the same edge set and fingerprint after a restart",
        ).config(timeout = 90.seconds) {
            val dir = Files.createTempDirectory("r1-chain")
            val truster = Secp256k1KeyPair.generate()
            val target = Secp256k1KeyPair.generate().publicKey
            val first = VeritasGrant.create(truster, target, trustMicros = 800_000)
            val second = VeritasGrant.create(truster, target, trustMicros = 0, previous = first)
            var fingerprint = emptyList<Byte>()
            session(dir) { _, gossip ->
                announce(gossip, first)
                announce(gossip, second)
                fingerprint = gossip.currentGrantsFingerprint()
                snapshot(gossip) shouldBe setOf(enc(second).toList())
            }
            session(dir) { _, gossip ->
                snapshot(gossip) shouldBe setOf(enc(second).toList())
                gossip.currentGrantsFingerprint() shouldBe fingerprint
            }
        }
    })
