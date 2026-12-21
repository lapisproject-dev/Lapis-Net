package net.lapisphilosophorum.lapisnet.browser

import io.github.oshai.kotlinlogging.KotlinLogging
import io.ipfs.cid.Cid
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.collections.shouldContainExactlyInAnyOrder
import io.kotest.matchers.shouldBe
import io.libp2p.core.pubsub.ValidationResult
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.networking.GossipPubSub
import net.lapisphilosophorum.lapisnet.networking.LapisNode
import net.lapisphilosophorum.lapisnet.networking.deriveLibp2pPeerId
import net.lapisphilosophorum.lapisnet.storage.BlockProvideScheduler
import net.lapisphilosophorum.lapisnet.storage.NabuStorage
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.time.Duration.Companion.seconds

private val logger = KotlinLogging.logger {}

/** One "process" on [dataDirectory]: node, storage, gossip. */
private fun <T> session(
    dataDirectory: Path,
    onBodyStored: ((Cid) -> Unit)? = null,
    block: (NabuStorage, PostAnnouncementGossip) -> T,
): T {
    val node = LapisNode.create(DualKeyIdentity.generate())
    node.start(bootstrapPeers = emptyList())
    try {
        val storage = NabuStorage.attach(node, dataDirectory)
        try {
            val pubsub = GossipPubSub.attach(node)
            try {
                val posts =
                    PostAnnouncementGossip.attach(pubsub, storage, dataDirectory.resolve(POST_INDEX_FILE), onBodyStored)
                try {
                    return block(storage, posts)
                } finally {
                    posts.stop()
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

private fun post(text: String): PostAnnouncement =
    PostAnnouncement.create(DualKeyIdentity.generate().secp256k1KeyPair, text.toByteArray())

/** What a gossip delivery does, with the manifest of the data directory. */
private fun receive(
    dataDirectory: Path,
    storage: NabuStorage,
    announcement: PostAnnouncement,
) {
    val manifest = PostIndexManifest(dataDirectory.resolve(POST_INDEX_FILE))
    PostAnnouncementGossip.acceptGossip(
        PostAnnouncementCodec.encode(announcement),
        DualKeyIdentity.generate().deriveLibp2pPeerId(),
        storage,
        PostAnnouncementIndex(),
        manifest,
        null,
    ) shouldBe ValidationResult.Valid
}

class PostAnnouncementRestartTest :
    FunSpec({
        test("own and gossiped posts are back after a restart, with their bodies").config(timeout = 90.seconds) {
            val dir = Files.createTempDirectory("post-restart")
            val own = post("my own post")
            val other = post("somebody else's post")
            var cids = emptyList<Cid>()
            session(dir) { storage, posts ->
                posts.announce(own)
                receive(dir, storage, other)
                cids = listOf(deriveBodyCid(own.bodyBytes), deriveBodyCid(other.bodyBytes))
            }

            val provided = CopyOnWriteArrayList<Cid>()
            val scheduler =
                BlockProvideScheduler(
                    object : net.lapisphilosophorum.lapisnet.storage.BlockProvideTarget {
                        override fun provide(
                            cid: Cid,
                            timeout: java.time.Duration,
                            fanout: Int,
                        ): Int = 0

                        override fun isServed(cid: Cid): Boolean = true

                        override fun isStopped(): Boolean = false
                    },
                )
            val onBodyStored: (Cid) -> Unit = {
                provided.add(it)
                scheduler.track(it)
            }
            session(dir, onBodyStored) { storage, posts ->
                posts.currentPosts().map { it.cid } shouldContainExactlyInAnyOrder cids
                posts.currentPosts().map { it.announcement }.toSet() shouldBe setOf(own, other)
                provided shouldContainExactlyInAnyOrder cids
                scheduler.trackedCount() shouldBe 2
                val resolved =
                    TimelineBodyResolver(storage, anonymity = false).resolve(
                        posts.currentPosts().map {
                            TimelineEntry(
                                cid = it.cid,
                                author = it.announcement.author,
                                publishedAtEpochSeconds = it.announcement.timestampSeconds,
                                credibility = Credibility(CredibilityLevel.NO_PATH, 0),
                                ltrWeightMsat = 0.0,
                                ltrRecordCount = 0,
                                ltrVerifiedCount = 0,
                                ltrUnverifiedCount = 0,
                                ltrNotCheckableCount = 0,
                                karmaScore = 0.0,
                                karmaVoteCount = 0,
                                filteredOut = false,
                            )
                        },
                    )
                resolved.getValue(cids[0]).text shouldBe "my own post"
                resolved.getValue(cids[1]).text shouldBe "somebody else's post"
                resolved.values.forEach { it.contentState shouldBe CONTENT_STATE_LOCAL }
            }
            scheduler.close()
            // a second restart does not grow the manifest
            Files.readAllLines(dir.resolve(POST_INDEX_FILE)).size shouldBe 3
        }

        test("tampered entries are skipped: wrong bytes for the CID, invalid signature, missing block").config(
            timeout = 90.seconds,
        ) {
            val dir = Files.createTempDirectory("post-restart-tamper")
            val good = post("kept")
            val swapped = post("block file overwritten")
            val manifestFile = dir.resolve(POST_INDEX_FILE)
            session(dir) { storage, posts ->
                posts.announce(good)
                val manifest = PostIndexManifest(manifestFile)
                manifest.load()
                // a wrapper with a broken signature, stored under its own (correct) CID
                val forged = PostAnnouncementCodec.encode(post("forged"))
                forged[forged.size - 1] = (forged[forged.size - 1] + 1).toByte()
                manifest.append(storage.put(forged))
                // not stored at all
                manifest.append(deriveBodyCid("never stored".toByteArray()))
                // stored, then the block file replaced by other (validly signed) bytes
                val swappedCid = storage.put(PostAnnouncementCodec.encode(swapped))
                manifest.append(swappedCid)
                val original = PostAnnouncementCodec.encode(swapped)
                val file =
                    Files
                        .walk(dir)
                        .use { paths ->
                            paths
                                .filter { Files.isRegularFile(it) && Files.size(it) == original.size.toLong() }
                                .toList()
                        }.single { Files.readAllBytes(it).contentEquals(original) }
                Files.write(file, PostAnnouncementCodec.encode(post("block file replaced!!!")))
            }
            session(dir) { _, posts ->
                posts.currentPosts().map { it.announcement } shouldBe listOf(good)
            }
        }

        test("a manifest that is not readable never prevents the start").config(timeout = 90.seconds) {
            val dir = Files.createTempDirectory("post-restart-broken")
            Files.createDirectory(dir.resolve(POST_INDEX_FILE))
            session(dir) { _, posts ->
                posts.currentPosts().shouldBeEmpty()
                posts.announce(post("still accepted"))
                posts.currentPosts().size shouldBe 1
            }
        }

        test("500 posts are restored (start cost is logged)").config(timeout = 180.seconds) {
            val dir = Files.createTempDirectory("post-restart-500")
            session(dir) { _, posts -> repeat(500) { posts.announce(post("post number $it")) } }
            val started = System.nanoTime()
            session(dir) { _, posts ->
                val millis = (System.nanoTime() - started) / 1_000_000
                logger.warn { "restart with 500 posts took $millis ms (node start included)" }
                posts.currentPosts().size shouldBe 500
            }
        }
    })
