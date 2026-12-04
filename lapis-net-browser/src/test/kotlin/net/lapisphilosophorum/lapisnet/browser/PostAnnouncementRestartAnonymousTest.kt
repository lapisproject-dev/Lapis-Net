package net.lapisphilosophorum.lapisnet.browser

import io.ipfs.cid.Cid
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.networking.GossipPubSub
import net.lapisphilosophorum.lapisnet.networking.LapisNode
import net.lapisphilosophorum.lapisnet.storage.NabuStorage
import net.lapisphilosophorum.lapisnet.storage.RemoteContentSource
import net.lapisphilosophorum.lapisnet.storage.StorageNetworkMode
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.atomic.AtomicInteger
import kotlin.time.Duration.Companion.seconds

/** Counts every call and answers nothing. */
private class RestartCountingSource : RemoteContentSource {
    val calls = AtomicInteger()

    override fun fetchBlock(
        cid: Cid,
        maxBytes: Int,
        timeout: Duration,
    ): ByteArray? {
        calls.incrementAndGet()
        return null
    }

    override fun resolveIpnsRecord(
        name: ByteArray,
        timeout: Duration,
    ): ByteArray? {
        calls.incrementAndGet()
        return null
    }

    override fun blockIfCached(cid: Cid): ByteArray? {
        calls.incrementAndGet()
        return null
    }
}

private fun anonymousSession(
    dataDirectory: Path,
    source: RestartCountingSource,
    block: (NabuStorage, PostAnnouncementGossip) -> Unit,
) {
    val node = LapisNode.create(DualKeyIdentity.generate(), mdnsEnabled = false)
    node.start()
    try {
        val storage =
            NabuStorage.attach(node, dataDirectory, networkMode = StorageNetworkMode.LOCAL_ONLY, remote = source)
        try {
            val pubsub = GossipPubSub.attach(node)
            try {
                val posts =
                    PostAnnouncementGossip.attach(pubsub, storage, dataDirectory.resolve(POST_INDEX_FILE), null)
                try {
                    block(storage, posts)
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

class PostAnnouncementRestartAnonymousTest :
    FunSpec({
        test("in anonymity mode the restore reads local data only").config(timeout = 90.seconds) {
            val dir = Files.createTempDirectory("post-restart-anon")
            val announcement =
                PostAnnouncement.create(DualKeyIdentity.generate().secp256k1KeyPair, "anonymous post".toByteArray())
            anonymousSession(dir, RestartCountingSource()) { _, posts -> posts.announce(announcement) }

            val source = RestartCountingSource()
            anonymousSession(dir, source) { storage, posts ->
                val cid = deriveBodyCid(announcement.bodyBytes)
                posts.currentPosts().map { it.cid } shouldBe listOf(cid)
                source.calls.get() shouldBe 0
                storage.bitswapRequestCount shouldBe 0
                String(storage.getLocal(cid)!!) shouldBe "anonymous post"
                source.calls.get() shouldBe 0
            }
        }
    })
