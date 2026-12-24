package net.lapisphilosophorum.lapisnet.karma

import io.ipfs.cid.Cid
import io.ipfs.multihash.Multihash
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.libp2p.core.pubsub.ValidationResult
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
import net.lapisphilosophorum.lapisnet.networking.GossipPubSub
import net.lapisphilosophorum.lapisnet.networking.LapisNode
import net.lapisphilosophorum.lapisnet.networking.deriveLibp2pPeerId
import net.lapisphilosophorum.lapisnet.storage.BlockDigestManifest
import net.lapisphilosophorum.lapisnet.storage.IndexRetention
import net.lapisphilosophorum.lapisnet.storage.NabuStorage
import net.lapisphilosophorum.lapisnet.storage.blockDigest
import net.lapisphilosophorum.lapisnet.storage.rawBlockCid
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.FileTime
import java.util.concurrent.TimeUnit
import kotlin.time.Duration.Companion.seconds

private const val HEADER = "lapis-karma-votes v1"
private const val MAX = KarmaVoteIndex.MAX_PERSISTED_VOTES
private const val DAY = 86_400L
private const val NOW = 1_800_000_000L
private val MAX_AGE = IndexRetention.KARMA_DEFAULT.maxAge!!.seconds

private val TARGET: Cid = Cid.buildCidV1(Cid.Codec.Raw, Multihash.Type.sha2_256, ByteArray(32) { 9 })

private fun vote(
    ts: Long,
    voter: Secp256k1KeyPair = Secp256k1KeyPair.generate(),
): KarmaVote = KarmaVote.create(voter, TARGET, ChainAnchorClaim(100, ByteArray(32) { 1 }, 200), timestampSeconds = ts)

private fun enc(item: KarmaVote): ByteArray = KarmaVoteCodec.encode(item)

private fun snapshot(gossip: KarmaGossip): Set<List<Byte>> =
    gossip.currentVotesForTarget(TARGET).map { enc(it).toList() }.toSet()

private fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }

private fun lines(dir: Path): List<String> = Files.readAllLines(dir.resolve(KARMA_INDEX_FILE))

/** The R4 clock guard reads the manifest's modification time, so tests must not depend on the real clock. */
private fun pinMtime(
    dir: Path,
    seconds: Long = NOW - 3_600,
) {
    Files.setLastModifiedTime(dir.resolve(KARMA_INDEX_FILE), FileTime.from(seconds, TimeUnit.SECONDS))
}

/** One "process" on [dir] with an injected clock; the production default retention is used unless given. */
private fun <T> session(
    dir: Path,
    now: Long = NOW,
    retention: IndexRetention = IndexRetention.KARMA_DEFAULT,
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
                val gossip =
                    KarmaGossip.attach(
                        pubsub,
                        storage,
                        dir.resolve(KARMA_INDEX_FILE),
                        maxEntries,
                        index,
                        retention,
                        { now },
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

private fun receive(
    dir: Path,
    storage: NabuStorage,
    bytes: ByteArray,
    index: KarmaVoteIndex,
): ValidationResult {
    val manifest = BlockDigestManifest(dir.resolve(KARMA_INDEX_FILE), HEADER, MAX)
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

class KarmaGossipExpiryTest :
    FunSpec({
        test("the boundary: maxAge is kept, one second older is dropped, and the file is compacted").config(
            timeout = 90.seconds,
        ) {
            val dir = Files.createTempDirectory("r3-karma-boundary")
            val fresh = vote(NOW)
            val atLimit = vote(NOW - MAX_AGE)
            val expired = vote(NOW - MAX_AGE - 1)
            session(dir) { _, gossip -> listOf(expired, atLimit, fresh).forEach { gossip.announce(it) } }
            lines(dir).size shouldBe 4
            session(dir) { _, gossip ->
                snapshot(gossip) shouldBe setOf(enc(atLimit).toList(), enc(fresh).toList())
            }
            lines(dir) shouldBe listOf(HEADER, hex(blockDigest(enc(atLimit))), hex(blockDigest(enc(fresh))))
            // stable on the next start
            session(dir) { _, gossip -> snapshot(gossip).size shouldBe 2 }
            lines(dir).size shouldBe 3
        }

        test("the voter's own votes and gossiped votes are treated alike").config(timeout = 90.seconds) {
            val dir = Files.createTempDirectory("r3-karma-mixed")
            val ownOld = vote(NOW - MAX_AGE - 10 * DAY)
            val gossipOld = vote(NOW - MAX_AGE - 10 * DAY)
            val ownNew = vote(NOW - DAY)
            val gossipNew = vote(NOW - 2 * DAY)
            val index = KarmaVoteIndex()
            session(dir, index = index) { storage, gossip ->
                gossip.announce(ownOld)
                gossip.announce(ownNew)
                receive(dir, storage, enc(gossipOld), index) shouldBe ValidationResult.Valid
                receive(dir, storage, enc(gossipNew), index) shouldBe ValidationResult.Valid
            }
            session(dir) { _, gossip ->
                snapshot(gossip) shouldBe setOf(enc(ownNew).toList(), enc(gossipNew).toList())
            }
            lines(dir).size shouldBe 3
        }

        test("an older-stamped vote that arrives later does not replace the newer one, also after a restart").config(
            timeout = 90.seconds,
        ) {
            val dir = Files.createTempDirectory("r3-karma-replace")
            val voter = Secp256k1KeyPair.generate()
            val a = vote(NOW, voter)
            val b = vote(NOW - MAX_AGE - 5 * DAY, voter)
            session(dir) { _, gossip ->
                gossip.announce(a)
                gossip.announce(b) // live: the older signed timestamp loses, whatever the arrival order
                snapshot(gossip) shouldBe setOf(enc(a).toList())
            }
            session(dir) { _, gossip ->
                snapshot(gossip) shouldBe setOf(enc(a).toList())
                gossip.currentVotesByVoter(voter.publicKey).map { enc(it).toList() } shouldBe listOf(enc(a).toList())
            }
            // b (expired, and never tracked) is compacted away
            lines(dir) shouldBe listOf(HEADER, hex(blockDigest(enc(a))))
        }

        test("expired entries release the persistence reservation").config(timeout = 90.seconds) {
            val dir = Files.createTempDirectory("r3-karma-cap")
            val live = vote(NOW)
            session(dir, maxEntries = 3) { _, gossip ->
                gossip.announce(vote(NOW - MAX_AGE - DAY))
                gossip.announce(vote(NOW - MAX_AGE - 2 * DAY))
                gossip.announce(live)
            }
            val index = KarmaVoteIndex(KarmaVoteIndex.MAX_TRACKED_VOTES, 3)
            session(dir, maxEntries = 3, index = index) { storage, gossip ->
                snapshot(gossip) shouldBe setOf(enc(live).toList())
                // two reservations are free again: two new foreign votes are durably stored
                val x = vote(NOW)
                val y = vote(NOW)
                val z = vote(NOW)
                receive(dir, storage, enc(x), index) shouldBe ValidationResult.Valid
                receive(dir, storage, enc(y), index) shouldBe ValidationResult.Valid
                storage.getLocal(rawBlockCid(enc(x))).shouldNotBeNull()
                storage.getLocal(rawBlockCid(enc(y))).shouldNotBeNull()
                // the third one is propagated, but the persistence cap of 3 is used up again
                receive(dir, storage, enc(z), index) shouldBe ValidationResult.Valid
                storage.getLocal(rawBlockCid(enc(z))) shouldBe null
            }
        }

        test("a vote stamped slightly in the future (clock skew) is restored, a far future one is not").config(
            timeout = 90.seconds,
        ) {
            val dir = Files.createTempDirectory("r3-karma-skew")
            val ahead = vote(NOW + 120)
            val farAhead = vote(NOW + 400 * DAY)
            session(dir) { _, gossip ->
                gossip.announce(ahead)
                gossip.announce(farAhead)
                // live gossip is unchanged: the far future vote is visible while the node runs
                snapshot(gossip) shouldBe setOf(enc(ahead).toList(), enc(farAhead).toList())
            }
            pinMtime(dir)
            session(dir) { _, gossip -> snapshot(gossip) shouldBe setOf(enc(ahead).toList()) }
            lines(dir) shouldBe listOf(HEADER, hex(blockDigest(enc(ahead))))
        }

        test("24 h ahead is kept, one second more is dropped and compacted").config(timeout = 90.seconds) {
            val dir = Files.createTempDirectory("r4-karma-boundary")
            val fresh = vote(NOW)
            val atLimit = vote(NOW + DAY)
            val beyond = vote(NOW + DAY + 1)
            session(dir) { _, gossip -> listOf(beyond, atLimit, fresh).forEach { gossip.announce(it) } }
            pinMtime(dir)
            session(dir) { _, gossip ->
                snapshot(gossip) shouldBe setOf(enc(atLimit).toList(), enc(fresh).toList())
            }
            lines(dir) shouldBe listOf(HEADER, hex(blockDigest(enc(atLimit))), hex(blockDigest(enc(fresh))))
        }

        test("a far future replacement is dropped and the replaced vote is not revived").config(
            timeout = 90.seconds,
        ) {
            val dir = Files.createTempDirectory("r4-karma-replace")
            val voter = Secp256k1KeyPair.generate()
            val v1 = vote(NOW, voter)
            val v2 = vote(NOW + 2 * DAY, voter)
            // an unrelated vote, so that the future vote is not the majority of the index
            val bystander = vote(NOW)
            session(dir) { _, gossip -> listOf(bystander, v1, v2).forEach { gossip.announce(it) } }
            pinMtime(dir)
            session(dir) { _, gossip ->
                snapshot(gossip) shouldBe setOf(enc(bystander).toList())
                gossip.currentVotesByVoter(voter.publicKey) shouldBe emptyList()
            }
            lines(dir) shouldBe listOf(HEADER, hex(blockDigest(enc(bystander))))
        }

        test(
            "a future-stamped vote that supersedes an older one is the winner live and after a restart",
        ).config(
            timeout = 90.seconds,
        ) {
            val dir = Files.createTempDirectory("r4-karma-replaced-future")
            val voter = Secp256k1KeyPair.generate()
            val v2 = vote(NOW + 2 * DAY, voter)
            val v1 = vote(NOW, voter)
            session(dir) { _, gossip ->
                listOf(v2, v1).forEach { gossip.announce(it) }
                // live: the newer signed timestamp wins, so the (future) v2 is tracked and v1 is superseded
                snapshot(gossip) shouldBe setOf(enc(v2).toList())
            }
            pinMtime(dir)
            // v2 is the only dated vote and ahead of the clock, so the restore treats the clock as suspect and keeps
            // it (the same rule as for any single future vote); v1 stays superseded. Live and restart agree.
            session(dir) { _, gossip -> snapshot(gossip) shouldBe setOf(enc(v2).toList()) }
        }

        test("own and gossiped future votes are treated alike").config(timeout = 90.seconds) {
            val dir = Files.createTempDirectory("r4-karma-mixed")
            val ownFuture = vote(NOW + 10 * DAY)
            val gossipFuture = vote(NOW + 10 * DAY)
            val ownNow = vote(NOW)
            val gossipNow = vote(NOW)
            val index = KarmaVoteIndex()
            session(dir, index = index) { storage, gossip ->
                gossip.announce(ownFuture)
                gossip.announce(ownNow)
                receive(dir, storage, enc(gossipFuture), index) shouldBe ValidationResult.Valid
                receive(dir, storage, enc(gossipNow), index) shouldBe ValidationResult.Valid
            }
            pinMtime(dir)
            session(dir) { _, gossip ->
                snapshot(gossip) shouldBe setOf(enc(ownNow).toList(), enc(gossipNow).toList())
            }
            lines(dir).size shouldBe 3
        }

        test("future entries release the persistence reservation").config(timeout = 90.seconds) {
            val dir = Files.createTempDirectory("r4-karma-cap")
            val live = listOf(vote(NOW), vote(NOW))
            session(dir, maxEntries = 4) { _, gossip ->
                live.forEach { gossip.announce(it) }
                gossip.announce(vote(NOW + 10 * DAY))
                gossip.announce(vote(NOW + 10 * DAY))
            }
            pinMtime(dir)
            val index = KarmaVoteIndex(KarmaVoteIndex.MAX_TRACKED_VOTES, 4)
            session(dir, maxEntries = 4, index = index) { storage, gossip ->
                snapshot(gossip) shouldBe live.map { enc(it).toList() }.toSet()
                val x = vote(NOW)
                val y = vote(NOW)
                receive(dir, storage, enc(x), index) shouldBe ValidationResult.Valid
                receive(dir, storage, enc(y), index) shouldBe ValidationResult.Valid
                storage.getLocal(rawBlockCid(enc(x))).shouldNotBeNull()
                storage.getLocal(rawBlockCid(enc(y))).shouldNotBeNull()
            }
        }

        test("a clock that is behind the file drops no vote").config(timeout = 90.seconds) {
            val dir = Files.createTempDirectory("r4-karma-behind")
            val v1 = vote(NOW)
            val v2 = vote(NOW - DAY)
            session(dir) { _, gossip -> listOf(v1, v2).forEach { gossip.announce(it) } }
            pinMtime(dir, NOW)
            val before = lines(dir)
            session(dir, now = NOW - 60 * DAY) { _, gossip ->
                snapshot(gossip) shouldBe setOf(enc(v1).toList(), enc(v2).toList())
            }
            lines(dir) shouldBe before
        }

        test("a clock that jumped far forward does not wipe the votes").config(timeout = 90.seconds) {
            val dir = Files.createTempDirectory("r3-karma-jump")
            val v1 = vote(NOW - 10 * DAY)
            val v2 = vote(NOW - 5 * DAY)
            session(dir) { _, gossip ->
                gossip.announce(v1)
                gossip.announce(v2)
            }
            session(dir, now = NOW + 10 * 365 * DAY) { _, gossip ->
                snapshot(gossip) shouldBe setOf(enc(v1).toList(), enc(v2).toList())
            }
        }

        test("without retention nothing expires").config(timeout = 90.seconds) {
            val dir = Files.createTempDirectory("r3-karma-none")
            val old = vote(1_000)
            val fresh = vote(NOW)
            session(dir) { _, gossip ->
                gossip.announce(old)
                gossip.announce(fresh)
            }
            session(dir, retention = IndexRetention.NONE) { _, gossip ->
                snapshot(gossip).size shouldBe 2
            }
        }
    })
