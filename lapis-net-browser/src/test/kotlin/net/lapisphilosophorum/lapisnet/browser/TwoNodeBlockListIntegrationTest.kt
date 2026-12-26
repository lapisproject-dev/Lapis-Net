package net.lapisphilosophorum.lapisnet.browser

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldNotContain
import kotlinx.coroutines.runBlocking
import net.lapisphilosophorum.lapisnet.browser.blocklist.BlockState
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.networking.GossipPubSubException
import kotlin.time.Duration.Companion.seconds

private class ListNode(
    val identity: DualKeyIdentity = DualKeyIdentity.generate(),
) {
    val server = startWiredTestServer(identity)
    val key get() = identity.secp256k1KeyPair.publicKey
    val hex get() = hexOfKey(key)

    private fun headers() =
        mapOf(
            "Host" to "127.0.0.1:${server.boundPort}",
            "Origin" to "http://127.0.0.1:${server.boundPort}",
            "Content-Type" to "application/json",
        )

    fun post(
        path: String,
        body: String,
    ) = rawHttp(server.boundPort, "POST", path, headers(), body)

    fun get(path: String) = rawHttp(server.boundPort, "GET", path, headers()).second

    fun refused() = runBlocking { server.blockListForTesting.status() }.refused

    fun set(
        other: ListNode,
        state: BlockState?,
    ) = runBlocking {
        if (state == null) {
            server.blockListForTesting.remove(other.key)
        } else {
            server.blockListForTesting.put(other.key, state)
        }
    }
}

/** Connects a to b and waits until both know each other's directory record and prekey bundle. */
private fun connect(
    a: ListNode,
    b: ListNode,
) {
    val address =
        b.server.nodeForTesting
            .listenAddresses()
            .first()
            .withP2P(b.server.nodeForTesting.peerId)
    a.post("/api/peers/connect", """{"multiaddr":"$address"}""").first shouldBe 200
    awaitCondition(60, "no directory convergence") {
        for (node in listOf(a, b)) {
            try {
                node.server.republishSelfForDmTesting()
            } catch (_: GossipPubSubException) {
                // the mesh is still forming
            }
        }
        a.server.peerDirectoryForDmTesting.lookup(b.key) != null &&
            a.server.prekeyBundleGossipForDmTesting.lookup(b.key) != null &&
            b.server.peerDirectoryForDmTesting.lookup(a.key) != null
    }
}

/** Sends from [from] until [condition] holds (gossip and dialling have no delivery guarantee right after connecting). */
private fun sendUntil(
    message: String,
    send: () -> Unit,
    condition: () -> Boolean,
) {
    awaitCondition(60, message) {
        if (!condition()) {
            send()
            Thread.sleep(700)
        }
        condition()
    }
}

/**
 * Two real nodes: what a muted or blocked key sends over DM, mail and calls, on the receiving node with no acceptance
 * gate configured.
 */
class TwoNodeBlockListIntegrationTest :
    FunSpec({
        test("DM and mail: blocked is dropped and counted, muted and unblocked are stored").config(
            timeout = 240.seconds,
        ) {
            val a = ListNode()
            val b = ListNode()
            try {
                connect(a, b)

                fun dm(text: String) {
                    a.post("/api/dm/${b.hex}", """{"body":"$text"}""")
                }

                fun mail(subject: String) {
                    a.post("/api/mail", """{"recipientsHex":["${b.hex}"],"subject":"$subject","body":"x"}""")
                }

                fun history() = b.get("/api/dm/${a.hex}")

                sendUntil("first DM", { dm("before-the-block") }) { history().contains("before-the-block") }
                sendUntil("first mail", { mail("mail-before") }) { b.get("/api/mail").contains("mail-before") }

                b.set(a, BlockState.BLOCK)
                sendUntil("refused DM", { dm("while-blocked") }) { b.refused().dm >= 1 }
                sendUntil("refused mail", { mail("mail-blocked") }) { b.refused().mail >= 1 }
                history() shouldNotContain "while-blocked"
                // earlier history stays
                history() shouldContain "before-the-block"
                b.get("/api/mail") shouldNotContain "mail-blocked"
                b.get("/api/mail") shouldContain "mail-before"
                b.get("/api/node/status") shouldContain "\"block-list\""

                b.set(a, BlockState.MUTE)
                sendUntil("muted DM", { dm("while-muted") }) { history().contains("while-muted") }
                sendUntil("muted mail", { mail("mail-muted") }) { b.get("/api/mail").contains("mail-muted") }

                b.set(a, null)
                sendUntil("DM after unblock", { dm("after-unblock") }) { history().contains("after-unblock") }
                // what was refused does not come back
                history() shouldNotContain "while-blocked"
            } finally {
                a.server.stop()
                b.server.stop()
            }
        }

        for (state in listOf(BlockState.BLOCK, BlockState.MUTE)) {
            test("a call from a $state key gets no answer and never rings").config(timeout = 150.seconds) {
                val a = ListNode()
                val b = ListNode()
                try {
                    connect(a, b)
                    // a call never starts a first contact
                    sendUntil("session", { a.post("/api/dm/${b.hex}", """{"body":"hi"}""") }) {
                        b.server.dmStoreForTesting
                            .peers()
                            .isNotEmpty()
                    }
                    b.set(a, state)
                    val calls = CallHttpClient(a.server)
                    calls.exchangeToken() shouldBe 200
                    val placed = calls.post("/api/call/place", "{\"peer\":\"${b.hex}\"}")
                    placed.statusCode() shouldBe 202
                    val hub = checkNotNull(b.server.callEventHubForTesting)
                    awaitCondition(30, "the INVITE was not handled") {
                        if (state == BlockState.BLOCK) b.refused().call == 1L else hub.blockedAttempts().size == 1
                    }
                    if (state == BlockState.BLOCK) {
                        hub.blockedAttempts().size shouldBe 0
                    } else {
                        hub.blockedAttempts().single().reason shouldBe CallBlockReason.MUTED
                        b.refused().call shouldBe 0
                    }
                    Thread.sleep(3_000)
                    checkNotNull(b.server.callManagerForTesting).activeCalls().size shouldBe 0
                    // the caller still waits: no REJECT and no ACCEPT arrived
                    val active = checkNotNull(a.server.callManagerForTesting).activeCalls()
                    active.map { it.state.name } shouldBe listOf("OUTGOING_RINGING")
                } finally {
                    a.server.stop()
                    b.server.stop()
                }
            }
        }
    })
