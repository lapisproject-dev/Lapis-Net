package net.lapisphilosophorum.lapisnet.karma

import io.ipfs.cid.Cid
import io.ipfs.multihash.Multihash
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

private const val HEADER = "lapis-karma-votes v1"
private const val MAX = KarmaVoteIndex.MAX_PERSISTED_VOTES

private val TARGET: Cid = Cid.buildCidV1(Cid.Codec.Raw, Multihash.Type.sha2_256, ByteArray(32) { 9 })

private fun mk(
    voter: Secp256k1KeyPair = Secp256k1KeyPair.generate(),
    timestampSeconds: Long = System.currentTimeMillis() / 1000,
): KarmaVote =
    KarmaVote.create(
        voter,
        TARGET,
        ChainAnchorClaim(
            100,
            ByteArray(32) {
                1
            },
            200,
        ),
        timestampSeconds = timestampSeconds,
    )

private fun enc(item: KarmaVote): ByteArray = KarmaVoteCodec.encode(item)

private fun announce(
    gossip: KarmaGossip,
    item: KarmaVote,
) {
    gossip.announce(item)
}

private fun snapshot(gossip: KarmaGossip): Set<List<Byte>> =
    gossip
        .currentVotesForTarget(TARGET)
        .map {
            enc(it).toList()
        }.toSet()

private fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }

/** One "process" on [dir]: node, storage, pubsub, gossip with the manifest file of the data directory. */
private fun <T> session(
    dir: Path,
    maxEntries: Int = MAX,
    index: KarmaVoteIndex = KarmaVoteIndex(),
    block: (NabuStorage, KarmaGossip) -> T,
): T {
    val node = LapisNode.create(DualKeyIdentity.generate())
    node.start(bootstrapPeers = emptyList())
    try {
        val storage = NabuStorage.attach(node, dir)
        try {
            val pubsub = GossipPubSub.attach(node)
            try {
                val gossip = KarmaGossip.attach(pubsub, storage, dir.resolve(KARMA_INDEX_FILE), maxEntries, index)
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
    index: KarmaVoteIndex = KarmaVoteIndex(),
    maxEntries: Int = MAX,
): ValidationResult {
    val manifest = BlockDigestManifest(dir.resolve(KARMA_INDEX_FILE), HEADER, maxEntries)
    try {
        return KarmaGossip.onGossipMessage(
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

private fun lines(dir: Path): List<String> = Files.readAllLines(dir.resolve(KARMA_INDEX_FILE))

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

class KarmaGossipRestartTest :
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

        test("tampered entries are skipped and compacted away").config(timeout = 90.seconds) {
            val dir = Files.createTempDirectory("r1-tamper")
            val good = mk()
            val swapped = mk()
            session(dir) { storage, gossip ->
                announce(gossip, good)
                val manifest = BlockDigestManifest(dir.resolve(KARMA_INDEX_FILE), HEADER, MAX)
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
            Files.write(dir.resolve(KARMA_INDEX_FILE), foreign)
            session(dir) { storage, gossip ->
                snapshot(gossip).shouldBeEmpty()
                announce(gossip, mk())
                receive(dir, storage, enc(mk())) shouldBe ValidationResult.Valid
            }
            Files.readAllBytes(dir.resolve(KARMA_INDEX_FILE)).contentEquals(foreign) shouldBe true
        }

        test("the entry cap holds across restarts, also for the persistence reservation").config(timeout = 90.seconds) {
            val dir = Files.createTempDirectory("r1-cap")
            val items = List(4) { mk() }
            session(dir, maxEntries = 3) { _, gossip -> items.forEach { announce(gossip, it) } }
            // the fourth one is stored, but not listed
            lines(dir).size shouldBe 4
            val fresh = mk()
            val capped = KarmaVoteIndex(MAX, 3)
            session(dir, maxEntries = 3, index = capped) { storage, gossip ->
                snapshot(gossip) shouldBe items.take(3).map { enc(it).toList() }.toSet()
                // the persistence cap of 3 is used up by the restored entries: a new foreign entry is propagated
                // and tracked, but not durably stored here
                receive(dir, storage, enc(fresh), index = capped) shouldBe ValidationResult.Valid
                storage.getLocal(rawBlockCid(enc(fresh))).shouldBeNull()
            }
        }

        test("an own entry after a flooded manifest survives a restart").config(timeout = 90.seconds) {
            val dir = Files.createTempDirectory("r1-flood")
            val own = mk()
            session(dir, maxEntries = 16) { storage, _ ->
                // 16 / 8 = 2 lines are kept back for own entries: foreign ones stop at 14
                repeat(20) { receive(dir, storage, enc(mk()), maxEntries = 16) shouldBe ValidationResult.Valid }
            }
            lines(dir).size shouldBe 15
            session(dir, maxEntries = 16) { _, gossip ->
                announce(gossip, own)
            }
            lines(dir).size shouldBe 16
            session(dir, maxEntries = 16) { _, gossip ->
                snapshot(gossip).contains(enc(own).toList()) shouldBe true
            }
        }

        test("a missing block is dropped and gone from the file after the restart").config(timeout = 90.seconds) {
            val dir = Files.createTempDirectory("r1-missing")
            val kept = mk()
            session(dir) { _, gossip -> announce(gossip, kept) }
            val manifest = BlockDigestManifest(dir.resolve(KARMA_INDEX_FILE), HEADER, MAX)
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
            Files.createDirectory(dir.resolve(KARMA_INDEX_FILE))
            session(dir) { _, gossip ->
                snapshot(gossip).shouldBeEmpty()
                announce(gossip, mk())
                snapshot(gossip).size shouldBe 1
            }
        }

        test(
            "a newer vote of the same voter replaces the older one, also after a restart",
        ).config(timeout = 90.seconds) {
            val dir = Files.createTempDirectory("r1-replace")
            val voter = Secp256k1KeyPair.generate()
            // the newer SIGNED timestamp wins, whatever the arrival order
            val ts = System.currentTimeMillis() / 1000
            val older = mk(voter, ts - 10)
            val newer = mk(voter, ts)
            session(dir) { _, gossip ->
                announce(gossip, older)
                announce(gossip, newer)
                snapshot(gossip) shouldBe setOf(enc(newer).toList())
            }
            lines(dir).size shouldBe 3
            session(dir) { _, gossip ->
                snapshot(gossip) shouldBe setOf(enc(newer).toList())
                gossip.currentVotesByVoter(voter.publicKey).map { enc(it).toList() } shouldBe
                    listOf(enc(newer).toList())
            }
            // the replaced vote is gone from the file
            lines(dir) shouldBe listOf(HEADER, hex(blockDigest(enc(newer))))
        }
    })
