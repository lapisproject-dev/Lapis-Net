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
            before.size shouldBe 2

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
