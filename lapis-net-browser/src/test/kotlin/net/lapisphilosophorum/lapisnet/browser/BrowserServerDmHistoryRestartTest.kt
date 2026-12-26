package net.lapisphilosophorum.lapisnet.browser

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import kotlinx.serialization.json.Json
import net.lapisphilosophorum.lapisnet.dm.DmAttachmentCipher
import net.lapisphilosophorum.lapisnet.dm.DmAttachmentRef
import net.lapisphilosophorum.lapisnet.dm.DmContent
import net.lapisphilosophorum.lapisnet.dm.DmDeliveryState
import net.lapisphilosophorum.lapisnet.dm.DmHistoryRetention
import net.lapisphilosophorum.lapisnet.dm.DmInboundMessage
import net.lapisphilosophorum.lapisnet.dm.DmRoute
import net.lapisphilosophorum.lapisnet.dm.EncryptedDmAttachmentBlobCodec
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
import net.lapisphilosophorum.lapisnet.mail.SentFolder
import net.lapisphilosophorum.lapisnet.ratchet.PrekeyStore
import java.nio.file.Files
import java.nio.file.Path
import java.security.SecureRandom
import java.time.Instant
import kotlin.io.path.listDirectoryEntries
import kotlin.io.path.name

private val json = Json { ignoreUnknownKeys = true }

private fun contentsOf(directory: Path): Map<String, List<Byte>> =
    directory.listDirectoryEntries().associate { it.name to Files.readAllBytes(it).toList() }

private fun get(
    server: BrowserServer,
    path: String,
): String {
    val (status, body) = rawHttp(server.boundPort, "GET", path, mapOf("Host" to "127.0.0.1:${server.boundPort}"))
    status shouldBe 200
    return body
}

/** Retries [assertion] until the first retention run of a fresh start has happened. */
private fun eventually(assertion: () -> Unit) {
    val deadline = System.nanoTime() + 30_000_000_000L
    while (true) {
        try {
            assertion()
            return
        } catch (e: AssertionError) {
            if (System.nanoTime() > deadline) throw e
            Thread.sleep(50)
        }
    }
}

/** The DM history of a [BrowserServer] across restarts on the same data directory. */
class BrowserServerDmHistoryRestartTest :
    FunSpec({
        test("conversations, sent entries, attachment keys and forwarding survive a restart") {
            val identity = DualKeyIdentity.generate()
            val dataDirectory = Files.createTempDirectory("dm-history-restart")
            val sender: Secp256k1PublicKey = DualKeyIdentity.generate().secp256k1KeyPair.publicKey
            val recipientOfSent: Secp256k1PublicKey = DualKeyIdentity.generate().secp256k1KeyPair.publicKey

            val encrypted = DmAttachmentCipher.encrypt("attached".toByteArray(), SecureRandom())
            val first = startWiredTestServer(identity, dataDirectory = dataDirectory)
            val received: DmAttachmentRef
            val sent: DmAttachmentRef
            try {
                val cid = first.storageForTesting.put(EncryptedDmAttachmentBlobCodec.encode(encrypted.blob))
                received = DmAttachmentRef(cid, "in.txt", "text/plain", 8, encrypted.key)
                sent = DmAttachmentRef(rawCidOf(byteArrayOf(9)), "out.txt", "text/plain", 8, ByteArray(32) { 9 })
                first.dmStoreForTesting.recordInbound(
                    DmInboundMessage(
                        sender,
                        ByteArray(0),
                        DmContent("received", listOf(received)),
                        true,
                        ByteArray(32),
                        1_000,
                    ),
                )
                first.dmStoreForTesting.recordOutbound(
                    recipientOfSent,
                    DmContent("sent", listOf(sent)),
                    DmDeliveryState.QUEUED_FOR_PICKUP,
                    2_000,
                    DmRoute.DIRECT,
                )
            } finally {
                first.stop()
            }

            val second = startWiredTestServer(identity, dataDirectory = dataDirectory)
            try {
                val conversations = json.decodeFromString<List<DmConversationSummary>>(get(second, "/api/dm"))
                conversations.map { it.peerPublicKeyHex } shouldBe
                    listOf(hexOfKey(recipientOfSent), hexOfKey(sender))

                val inbound =
                    json
                        .decodeFromString<List<DmMessageResponse>>(get(second, "/api/dm/${hexOfKey(sender)}"))
                        .single()
                inbound.direction shouldBe "inbound"
                inbound.body shouldBe "received"
                inbound.quarantined shouldBe true
                inbound.attachments.single().name shouldBe "in.txt"

                val outbound =
                    json
                        .decodeFromString<List<DmMessageResponse>>(
                            get(second, "/api/dm/${hexOfKey(recipientOfSent)}"),
                        ).single()
                outbound.direction shouldBe "outbound"
                outbound.deliveryState shouldBe "QUEUED_FOR_PICKUP"
                outbound.route shouldBe "direct"
                outbound.attachments.single().name shouldBe "out.txt"

                val source =
                    BrowserOutboundAttachmentSource(second.dmStoreForTesting, SentFolder(), { null })
                source
                    .find(sent.cid)
                    .shouldNotBeNull()
                    .attachmentKey
                    .toList() shouldBe sent.encryptionKey.toList()

                // forward the restored inbound attachment to a recipient that is offline
                val recipient = DualKeyIdentity.generate()
                val prekeys =
                    PrekeyStore.create(
                        Files.createTempDirectory("dm-history-restart-peer"),
                        recipient,
                        oneTimePrekeyCount = 2,
                    )
                runCatching {
                    second.prekeyBundleGossipForDmTesting.announce(
                        prekeys.publishBundle(recipient, Instant.now().epochSecond + 3600),
                    )
                }
                // quarantined until accepted (the accept decision itself is persisted, see BrowserServerAcceptedContactsRestartTest)
                val headers =
                    mapOf(
                        "Host" to "127.0.0.1:${second.boundPort}",
                        "Origin" to "http://127.0.0.1:${second.boundPort}",
                        "Content-Type" to "application/json",
                    )
                rawHttp(second.boundPort, "POST", "/api/dm/${hexOfKey(sender)}/accept", headers, "{}")
                    .first shouldBe 200
                val body =
                    """{"body":"fwd","sourcePeerHex":"${hexOfKey(sender)}","sourceEpochSecond":1000,""" +
                        """"sourceAttachmentCids":["${received.cid}"]}"""
                val (status, response) =
                    rawHttp(
                        second.boundPort,
                        "POST",
                        "/api/dm/${hexOfKey(recipient.secp256k1KeyPair.publicKey)}/forward",
                        headers,
                        body,
                    )
                status shouldBe 200
                response shouldContain "\"attachments\":1"
            } finally {
                second.stop()
            }
        }

        test("the configured retention reaches the history; a shorter one is deferred and a clock jump pauses") {
            val identity = DualKeyIdentity.generate()
            val dataDirectory = Files.createTempDirectory("dm-history-retention")
            val peer = DualKeyIdentity.generate().secp256k1KeyPair.publicKey
            val now = Instant.now().epochSecond

            fun status(server: BrowserServer): DmHistoryRetentionResponse {
                val own = "127.0.0.1:${server.boundPort}"
                val (code, body) =
                    rawHttp(
                        server.boundPort,
                        "GET",
                        "/api/dm/history-retention",
                        mapOf("Host" to own, "Origin" to "http://$own"),
                    )
                code shouldBe 200
                return json.decodeFromString(body)
            }

            val first = startWiredTestServer(identity, dataDirectory = dataDirectory, dmHistoryWallClock = { now })
            try {
                first.dmStoreForTesting.recordOutbound(peer, DmContent("kept"), DmDeliveryState.SENT)
                status(first).retentionDays shouldBe 90
            } finally {
                first.stop()
            }
            val shorter = BrowserConfig(dmHistory = DmHistorySettings(DmHistoryRetention.Days(30)))
            val second =
                startWiredTestServer(
                    identity,
                    config = shorter,
                    dataDirectory = dataDirectory,
                    dmHistoryWallClock = { now + 60 },
                )
            try {
                eventually { status(second).state shouldBe "deferred-change" }
                status(second).retentionDays shouldBe 30
            } finally {
                second.stop()
            }
            val third =
                startWiredTestServer(
                    identity,
                    config = shorter,
                    dataDirectory = dataDirectory,
                    dmHistoryWallClock = { now + 400 * 86_400L },
                )
            try {
                eventually { status(third).state shouldBe "paused-clock" }
                status(third).pauseReason shouldBe "clock-ahead"
                third.dmStoreForTesting.historyFor(peer).map { it.content.body } shouldBe listOf("kept")
            } finally {
                third.stop()
            }
        }

        test("another identity on the same data directory starts empty and leaves the history untouched") {
            val identity = DualKeyIdentity.generate()
            val dataDirectory = Files.createTempDirectory("dm-history-foreign")
            val peer = DualKeyIdentity.generate().secp256k1KeyPair.publicKey
            val first = startWiredTestServer(identity, dataDirectory = dataDirectory)
            try {
                first.dmStoreForTesting.recordOutbound(peer, DmContent("mine"), DmDeliveryState.SENT)
            } finally {
                first.stop()
            }
            val history = dataDirectory.resolve(DM_HISTORY_DIRECTORY)
            val before = contentsOf(history)
            // owner marker, key file and one conversation
            before.size shouldBe 3

            // fresh directory state for everything else would be another node; only the DM history is shared here
            val other = Files.createTempDirectory("dm-history-foreign-other")
            val target = Files.createDirectory(other.resolve(DM_HISTORY_DIRECTORY))
            history.listDirectoryEntries().forEach { Files.copy(it, target.resolve(it.name)) }
            val second = startWiredTestServer(DualKeyIdentity.generate(), dataDirectory = other)
            try {
                get(second, "/api/dm") shouldBe "[]"
            } finally {
                second.stop()
            }
            contentsOf(target) shouldBe before
        }
    })
