package net.lapisphilosophorum.lapisnet.karma

import io.ipfs.cid.Cid
import io.ipfs.multihash.Multihash
import io.kotest.core.spec.style.FunSpec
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
import java.nio.file.Files
import java.nio.file.Path
import kotlin.time.Duration.Companion.seconds

private const val HEADER = "lapis-karma-votes v1"
private val TARGET: Cid = Cid.buildCidV1(Cid.Codec.Raw, Multihash.Type.sha2_256, ByteArray(32) { 7 })

private fun mk(
    voter: Secp256k1KeyPair,
    ts: Long,
): KarmaVote = KarmaVote.create(voter, TARGET, ChainAnchorClaim(100, ByteArray(32) { 1 }, 200), timestampSeconds = ts)

private fun enc(v: KarmaVote) = KarmaVoteCodec.encode(v)

private fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }

private fun listed(path: Path): List<String> =
    if (Files.exists(path)) Files.readAllLines(path).filter { it.isNotBlank() }.drop(1) else emptyList()

private fun <T> session(
    dir: Path,
    block: (NabuStorage, KarmaGossip) -> T,
): T {
    val node = LapisNode.create(DualKeyIdentity.generate())
    node.start(bootstrapPeers = emptyList())
    try {
        val storage = NabuStorage.attach(node, dir)
        try {
            val pubsub = GossipPubSub.attach(node)
            try {
                // timestamps in these tests are small: keep them inside the restore window with a fixed clock
                val gossip =
                    KarmaGossip.attach(
                        pubsub,
                        storage,
                        dir.resolve(KARMA_INDEX_FILE),
                        1000,
                        KarmaVoteIndex(),
                        net.lapisphilosophorum.lapisnet.storage.IndexRetention.NONE,
                    )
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

class KarmaSupersededTest :
    FunSpec({
        test("gossip: a replay of an older vote is Ignored - not reserved, not stored, not listed").config(
            timeout = 90.seconds,
        ) {
            val dir = Files.createTempDirectory("karma-superseded")
            val path = dir.resolve(KARMA_INDEX_FILE)
            val node = LapisNode.create(DualKeyIdentity.generate())
            node.start(bootstrapPeers = emptyList())
            try {
                val storage = NabuStorage.attach(node, dir)
                val manifest = BlockDigestManifest(path, HEADER, 100)
                val from = DualKeyIdentity.generate().deriveLibp2pPeerId()
                val voter = Secp256k1KeyPair.generate()
                val a = mk(voter, 100)
                val b = mk(voter, 200)
                val index = KarmaVoteIndex(maxTracked = 100, maxPersisted = 2)

                KarmaGossip.onGossipMessage(enc(a), from, storage, index, manifest) shouldBe ValidationResult.Valid
                KarmaGossip.onGossipMessage(enc(b), from, storage, index, manifest) shouldBe ValidationResult.Valid
                val before = listed(path)
                KarmaGossip.onGossipMessage(enc(a), from, storage, index, manifest) shouldBe ValidationResult.Ignore
                listed(path) shouldBe before
                index.votesForTarget(TARGET) shouldBe listOf(b)
                // no reservation was taken: a third, unrelated vote still finds room under maxPersisted = 2? a and b hold
                // the two slots, so the cap is full - the replay must not have changed that either way
                index.tryReservePersistence(mk(Secp256k1KeyPair.generate(), 1)) shouldBe false
                manifest.close()
            } finally {
                node.stop()
            }
        }

        test("restart: live A, B, A-replay ends with B; and B listed before A restores to the same winner").config(
            timeout = 120.seconds,
        ) {
            val dir = Files.createTempDirectory("karma-superseded-restart")
            val voter = Secp256k1KeyPair.generate()
            val a = mk(voter, 100)
            val b = mk(voter, 200)
            session(dir) { _, gossip ->
                gossip.announce(a)
                gossip.announce(b)
                gossip.announce(a) // own replay: the index declines it, nothing changes
                gossip.currentVotesForTarget(TARGET) shouldBe listOf(b)
            }
            session(dir) { _, gossip -> gossip.currentVotesForTarget(TARGET) shouldBe listOf(b) }

            // now the manifest order is B then A (A written directly into storage and manifest)
            val dir2 = Files.createTempDirectory("karma-superseded-restart2")
            session(dir2) { storage, gossip ->
                gossip.announce(b)
                storage.put(enc(a))
                BlockDigestManifest(dir2.resolve(KARMA_INDEX_FILE), HEADER, 1000).also {
                    it.append(blockDigest(enc(a)), own = true)
                    it.close()
                }
            }
            session(dir2) { _, gossip -> gossip.currentVotesForTarget(TARGET) shouldBe listOf(b) }
            // the loser is compacted away by the restore
            listed(dir2.resolve(KARMA_INDEX_FILE)) shouldBe listOf(hex(blockDigest(enc(b))))
        }
    })
