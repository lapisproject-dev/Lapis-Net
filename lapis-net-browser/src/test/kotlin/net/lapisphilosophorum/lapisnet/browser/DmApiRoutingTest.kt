package net.lapisphilosophorum.lapisnet.browser

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.contentType
import io.ktor.server.testing.testApplication
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import net.lapisphilosophorum.lapisnet.directory.PeerDirectoryGossip
import net.lapisphilosophorum.lapisnet.directory.PrekeyBundleGossip
import net.lapisphilosophorum.lapisnet.dm.DmAcceptedContacts
import net.lapisphilosophorum.lapisnet.dm.DmAttachmentCipher
import net.lapisphilosophorum.lapisnet.dm.DmAttachmentRef
import net.lapisphilosophorum.lapisnet.dm.DmContent
import net.lapisphilosophorum.lapisnet.dm.DmContentCodec
import net.lapisphilosophorum.lapisnet.dm.DmDeliveryState
import net.lapisphilosophorum.lapisnet.dm.DmInboundMessage
import net.lapisphilosophorum.lapisnet.dm.DmSessionManager
import net.lapisphilosophorum.lapisnet.dm.DmStore
import net.lapisphilosophorum.lapisnet.dm.EncryptedDmAttachmentBlobCodec
import net.lapisphilosophorum.lapisnet.dm.MailboxGossip
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.karma.BitcoinTimeAnchorSource
import net.lapisphilosophorum.lapisnet.karma.KarmaGossip
import net.lapisphilosophorum.lapisnet.karma.TimeAnchorLookupResult
import net.lapisphilosophorum.lapisnet.mail.InboxGossip
import net.lapisphilosophorum.lapisnet.mail.MailSender
import net.lapisphilosophorum.lapisnet.mail.SentFolder
import net.lapisphilosophorum.lapisnet.networking.GossipPubSub
import net.lapisphilosophorum.lapisnet.networking.LapisNode
import net.lapisphilosophorum.lapisnet.ratchet.PrekeyStore
import net.lapisphilosophorum.lapisnet.storage.NabuStorage
import net.lapisphilosophorum.lapisnet.trust.VeritasGossip
import net.lapisphilosophorum.lapisnet.virtus.LtrGossip
import java.nio.file.Files
import java.security.SecureRandom
import java.time.Instant
import java.util.Base64

private val json = Json { ignoreUnknownKeys = true }

private object DmTestNoAnchorSource : BitcoinTimeAnchorSource {
    override fun findFirstOutgoingTransaction(
        pubkey: net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey,
    ): TimeAnchorLookupResult = TimeAnchorLookupResult.NotFound

    override fun currentChainTipHeight(): Int = 0
}

/**
 * Single-node harness, mirroring [MailTestHarness] (`BrowserApiMailRoutingTest.kt`) exactly -
 * duplicated locally for the same "that class is `private` to its own file" reason that file's own
 * doc comment gives. A single, never-connected [LapisNode] is enough for every test below: history
 * listing/reading/accepting is exercised by writing directly into [DmStore]/[DmAcceptedContacts]
 * (mirroring [DmSessionManager.addInboundListener]'s own intended caller, without needing a real
 * two-node handshake) - see [TwoNodeDmBrowserIntegrationTest] for the real two-node, real-gossip,
 * real-send proof this file deliberately does not attempt.
 */
private class DmTestHarness(
    val identity: DualKeyIdentity = DualKeyIdentity.generate(),
) {
    val node: LapisNode = LapisNode.create(identity)
    val storage: NabuStorage
    val pubsub: GossipPubSub
    val veritas: VeritasGossip
    val virtus: LtrGossip
    val karma: KarmaGossip
    val posts: PostAnnouncementGossip
    val mailInbox: InboxGossip
    val peerDirectory: PeerDirectoryGossip
    val prekeyBundleGossip: PrekeyBundleGossip
    val mailboxGossip: MailboxGossip
    val dmSessionManager: DmSessionManager
    val dmStore = DmStore()
    val dmAcceptedContacts = DmAcceptedContacts()
    val deps: BrowserApiDependencies

    init {
        node.start(bootstrapPeers = emptyList())
        storage = NabuStorage.attach(node, Files.createTempDirectory("dm-api-routing-test"))
        pubsub = GossipPubSub.attach(node)
        veritas = VeritasGossip.attach(pubsub, storage)
        virtus = LtrGossip.attach(pubsub, storage)
        karma = KarmaGossip.attach(pubsub, storage)
        posts = PostAnnouncementGossip.attach(pubsub, storage)
        val karmaAnchorCache = KarmaAnchorCache(DmTestNoAnchorSource)
        mailInbox = InboxGossip.attach(pubsub, storage, identity.secp256k1KeyPair.publicKey)
        val mailSender = MailSender(pubsub, storage)
        val sentFolder = SentFolder()

        peerDirectory = PeerDirectoryGossip.attach(pubsub, storage)
        prekeyBundleGossip = PrekeyBundleGossip.attach(pubsub, storage)
        mailboxGossip = MailboxGossip.attach(pubsub, storage, identity.secp256k1KeyPair.publicKey)
        val prekeyStore =
            PrekeyStore.create(
                Files.createTempDirectory("dm-api-routing-test-prekeys"),
                identity,
                oneTimePrekeyCount = 2,
            )
        dmSessionManager =
            DmSessionManager.attach(
                identity,
                prekeyStore,
                node,
                peerDirectory,
                prekeyBundleGossip,
                mailboxGossip,
                storage,
                pubsub,
                Files.createTempDirectory("dm-api-routing-test-sessions"),
                "test-passphrase".toCharArray(),
            )

        deps =
            BrowserApiDependencies(
                TEST_API_TOKEN,
                identity,
                node,
                storage,
                veritas,
                virtus,
                karma,
                posts,
                karmaAnchorCache,
                mailInbox,
                mailSender,
                sentFolder,
                dm = DmApiDependencies(peerDirectory, dmSessionManager, dmStore, dmAcceptedContacts),
            )
    }

    fun putEncryptedAttachment(
        bytes: ByteArray,
        mime: String = "text/plain",
    ): DmAttachmentRef {
        val encrypted = DmAttachmentCipher.encrypt(bytes, SecureRandom())
        val cid = storage.put(EncryptedDmAttachmentBlobCodec.encode(encrypted.blob))
        return DmAttachmentRef(cid, "note.txt", mime, bytes.size.toLong(), encrypted.key)
    }

    /** A recipient whose prekey bundle this node knows; it is offline, so a send is queued. */
    fun forwardRecipient(): net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey {
        val recipient = DualKeyIdentity.generate()
        val store =
            PrekeyStore.create(
                Files.createTempDirectory("dm-api-routing-peer"),
                recipient,
                oneTimePrekeyCount = 2,
            )
        runCatching { prekeyBundleGossip.announce(store.publishBundle(recipient, Instant.now().epochSecond + 3600)) }
        return recipient.secp256k1KeyPair.publicKey
    }

    fun inbound(
        sender: net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey,
        epochSecond: Long,
        attachments: List<DmAttachmentRef>,
        quarantined: Boolean = false,
    ) = dmStore.recordInbound(
        net.lapisphilosophorum.lapisnet.dm.DmInboundMessage(
            sender,
            ByteArray(0),
            DmContent("original", attachments),
            quarantined,
            ByteArray(1),
            epochSecond,
        ),
    )

    fun stop() {
        runCatching { dmSessionManager.stop() }
        mailboxGossip.stop()
        prekeyBundleGossip.stop()
        peerDirectory.stop()
        mailInbox.stop()
        posts.stop()
        karma.stop()
        virtus.stop()
        veritas.stop()
        pubsub.stop()
        storage.stop()
        runCatching { node.stop() }
    }
}

private fun hexOf(publicKey: net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey): String =
    publicKey.bytes.joinToString("") { "%02x".format(it) }

private fun forwardBody(
    source: net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey,
    epochSecond: Long,
    cids: List<String>,
    body: String = "fwd",
): String = json.encodeToString(DmForwardRequest(body, hexOf(source), epochSecond, cids))

private suspend fun io.ktor.client.HttpClient.forward(
    target: net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey,
    body: String,
    extra: io.ktor.client.request.HttpRequestBuilder.() -> Unit = {},
) = post("/api/dm/${hexOf(target)}/forward") {
    contentType(ContentType.Application.Json)
    setBody(body)
    extra()
}

class DmApiRoutingTest :
    FunSpec({
        test("percent-encoded and static paths cannot bypass the Host guard") {
            val harness = DmTestHarness()
            try {
                testApplication {
                    application { installBrowserApi(harness.deps) }
                    for (path in listOf("/%61pi/dm", "/%61pi/identity", "/%61pi/mail", "/")) {
                        val response = apiClient.get(path) { header(HttpHeaders.Host, "evil.example:7878") }
                        response.status.value shouldBe 421
                    }
                }
            } finally {
                harness.stop()
            }
        }

        test("read routes refuse a foreign Host header (DNS rebinding)") {
            val harness = DmTestHarness()
            val peer = DualKeyIdentity.generate().secp256k1KeyPair.publicKey
            try {
                testApplication {
                    application { installBrowserApi(harness.deps) }
                    for (path in listOf("/api/dm", "/api/dm/${hexOf(peer)}", "/api/dm/attachment/${hexOf(peer)}/x")) {
                        val response = apiClient.get(path) { header(HttpHeaders.Host, "evil.example:7878") }
                        response.status.value shouldBe 421
                    }
                }
            } finally {
                harness.stop()
            }
        }

        test("GET /api/dm lists conversations with last-message preview and accepted flag") {
            val harness = DmTestHarness()
            val peer = DualKeyIdentity.generate().secp256k1KeyPair.publicKey
            try {
                harness.dmStore.recordInbound(
                    DmInboundMessage(
                        sender = peer,
                        plaintext = ByteArray(0),
                        content = DmContent("hello there"),
                        quarantined = true,
                        dedupKey = ByteArray(1),
                        receivedAtEpochSecond = Instant.now().epochSecond,
                    ),
                )

                testApplication {
                    application { installBrowserApi(harness.deps) }
                    val response = apiClient.get("/api/dm")
                    response.status shouldBe HttpStatusCode.OK
                    val conversations = json.decodeFromString<List<DmConversationSummary>>(response.bodyAsText())
                    conversations.size shouldBe 1
                    conversations.single().peerPublicKeyHex shouldBe hexOf(peer)
                    conversations.single().lastMessage.body shouldBe "hello there"
                    conversations.single().lastMessage.quarantined shouldBe true
                    conversations.single().accepted shouldBe false
                }
            } finally {
                harness.stop()
            }
        }

        test("GET /api/dm/{peerHex} returns full history in order, including attachment metadata") {
            val harness = DmTestHarness()
            val peer = DualKeyIdentity.generate().secp256k1KeyPair.publicKey
            try {
                val attachment = harness.putEncryptedAttachment("attachment bytes".toByteArray())
                harness.dmStore.recordInbound(
                    DmInboundMessage(
                        sender = peer,
                        plaintext = ByteArray(0),
                        content = DmContent("first"),
                        quarantined = false,
                        dedupKey = ByteArray(1),
                        receivedAtEpochSecond = Instant.now().epochSecond,
                    ),
                )
                harness.dmStore.recordOutbound(peer, DmContent("second", listOf(attachment)), DmDeliveryState.SENT)

                testApplication {
                    application { installBrowserApi(harness.deps) }
                    val response = apiClient.get("/api/dm/${hexOf(peer)}")
                    response.status shouldBe HttpStatusCode.OK
                    val history = json.decodeFromString<List<DmMessageResponse>>(response.bodyAsText())
                    history.size shouldBe 2
                    history[0].direction shouldBe "inbound"
                    history[0].body shouldBe "first"
                    history[1].direction shouldBe "outbound"
                    history[1].body shouldBe "second"
                    history[1].deliveryState shouldBe "SENT"
                    history[1].attachments.size shouldBe 1
                    history[1].attachments.single().name shouldBe "note.txt"
                }
            } finally {
                harness.stop()
            }
        }

        test("GET /api/dm/{peerHex} with a malformed hex returns 400") {
            val harness = DmTestHarness()
            try {
                testApplication {
                    application { installBrowserApi(harness.deps) }
                    val response = apiClient.get("/api/dm/not-hex")
                    response.status shouldBe HttpStatusCode.BadRequest
                }
            } finally {
                harness.stop()
            }
        }

        test("POST /api/dm/{peerHex}/accept marks a peer accepted") {
            val harness = DmTestHarness()
            val peer = DualKeyIdentity.generate().secp256k1KeyPair.publicKey
            try {
                harness.dmAcceptedContacts.isAccepted(peer) shouldBe false
                testApplication {
                    application { installBrowserApi(harness.deps) }
                    // See DmAcceptRequest's own doc comment - a JSON body is required, even though
                    // it carries no information itself, so this route is not a CSRF-exploitable
                    // "no body" POST like a plain cross-origin <form> could otherwise reach.
                    val response =
                        apiClient.post("/api/dm/${hexOf(peer)}/accept") {
                            contentType(ContentType.Application.Json)
                            setBody("{}")
                        }
                    response.status shouldBe HttpStatusCode.OK
                }
                harness.dmAcceptedContacts.isAccepted(peer) shouldBe true
            } finally {
                harness.stop()
            }
        }

        test("GET /api/dm/attachment/{peerHex}/{cid} decrypts and returns a locally-stored attachment") {
            val harness = DmTestHarness()
            val peer = DualKeyIdentity.generate().secp256k1KeyPair.publicKey
            try {
                val attachment = harness.putEncryptedAttachment("secret bytes".toByteArray())
                harness.dmStore.recordOutbound(
                    peer,
                    DmContent("with attachment", listOf(attachment)),
                    DmDeliveryState.SENT,
                )

                testApplication {
                    application { installBrowserApi(harness.deps) }
                    val response =
                        apiClient.get("/api/dm/attachment/${hexOf(peer)}/${attachment.cid}") {
                            header("Sec-Fetch-Site", "same-origin")
                        }
                    response.status shouldBe HttpStatusCode.OK
                    response.bodyAsText() shouldBe "secret bytes"
                }
            } finally {
                harness.stop()
            }
        }

        test("GET /api/dm/attachment never echoes a hostile sender MIME type: octet-stream, attachment, sandbox CSP") {
            val harness = DmTestHarness()
            val peer = DualKeyIdentity.generate().secp256k1KeyPair.publicKey
            try {
                val html = "<html><script>alert(1)</script></html>"
                val attachment = harness.putEncryptedAttachment(html.toByteArray(), mime = "text/html")
                harness.dmStore.recordOutbound(peer, DmContent("hostile", listOf(attachment)), DmDeliveryState.SENT)
                testApplication {
                    application { installBrowserApi(harness.deps) }
                    val response =
                        apiClient.get("/api/dm/attachment/${hexOf(peer)}/${attachment.cid}") {
                            header("Sec-Fetch-Site", "same-origin")
                        }
                    response.status shouldBe HttpStatusCode.OK
                    response.headers[HttpHeaders.ContentType] shouldBe "application/octet-stream"
                    response.headers[HttpHeaders.ContentDisposition]!!.startsWith("attachment") shouldBe true
                    response.headers["X-Content-Type-Options"] shouldBe "nosniff"
                    response.headers.getAll("Content-Security-Policy")!!.any { it.contains("sandbox") } shouldBe true
                    response.bodyAsText() shouldBe html
                }
            } finally {
                harness.stop()
            }
        }

        test("POST /api/dm/{peerHex} to an unknown recipient fails cleanly with 502, no history recorded") {
            val harness = DmTestHarness()
            val peer = DualKeyIdentity.generate().secp256k1KeyPair.publicKey
            try {
                testApplication {
                    application { installBrowserApi(harness.deps) }
                    val response =
                        apiClient.post("/api/dm/${hexOf(peer)}") {
                            contentType(ContentType.Application.Json)
                            setBody(json.encodeToString(NewDmRequest(body = "hi")))
                        }
                    response.status shouldBe HttpStatusCode.BadGateway
                    // the exception message (which names peers) is never passed on
                    response.bodyAsText() shouldBe """{"error":"dm-send-failed"}"""
                }
                harness.dmStore.historyFor(peer).size shouldBe 0
            } finally {
                harness.stop()
            }
        }

        test(
            "POST /api/dm/{peerHex}/accept without a JSON body is rejected (CSRF hardening regression)",
        ) {
            // V0.8.6b hardening-pass finding: this route used to accept a plain, body-less POST -
            // exactly the shape a cross-origin <form method="POST"> can send without triggering a
            // CORS preflight (see DmAcceptRequest's own doc comment). Asserting this is no longer
            // 200 is the regression test for that fix.
            val harness = DmTestHarness()
            val peer = DualKeyIdentity.generate().secp256k1KeyPair.publicKey
            try {
                testApplication {
                    application { installBrowserApi(harness.deps) }
                    val response = apiClient.post("/api/dm/${hexOf(peer)}/accept")
                    response.status shouldNotBe HttpStatusCode.OK
                }
                harness.dmAcceptedContacts.isAccepted(peer) shouldBe false
            } finally {
                harness.stop()
            }
        }

        test("POST /api/dm/{peerHex} rejects an oversized body with 400") {
            val harness = DmTestHarness()
            val peer = DualKeyIdentity.generate().secp256k1KeyPair.publicKey
            try {
                testApplication {
                    application { installBrowserApi(harness.deps) }
                    val response =
                        apiClient.post("/api/dm/${hexOf(peer)}") {
                            contentType(ContentType.Application.Json)
                            val oversizedBody = "x".repeat(DmContentCodec.MAX_DM_BODY_BYTES + 1)
                            setBody(json.encodeToString(NewDmRequest(body = oversizedBody)))
                        }
                    response.status shouldBe HttpStatusCode.BadRequest
                }
                harness.dmStore.historyFor(peer).size shouldBe 0
            } finally {
                harness.stop()
            }
        }

        test("POST /api/dm/{peerHex} rejects more than MAX_DM_ATTACHMENTS attachments with 400") {
            val harness = DmTestHarness()
            val peer = DualKeyIdentity.generate().secp256k1KeyPair.publicKey
            try {
                val tooMany =
                    (0..DmContentCodec.MAX_DM_ATTACHMENTS).map {
                        NewDmAttachmentRequest(name = "a$it.txt", mime = "text/plain", contentBase64 = "AAAA")
                    }
                testApplication {
                    application { installBrowserApi(harness.deps) }
                    val response =
                        apiClient.post("/api/dm/${hexOf(peer)}") {
                            contentType(ContentType.Application.Json)
                            setBody(json.encodeToString(NewDmRequest(body = "hi", attachments = tooMany)))
                        }
                    response.status shouldBe HttpStatusCode.BadRequest
                }
                harness.dmStore.historyFor(peer).size shouldBe 0
            } finally {
                harness.stop()
            }
        }

        test("POST /api/dm/{peerHex} rejects malformed base64 attachment content with 400") {
            val harness = DmTestHarness()
            val peer = DualKeyIdentity.generate().secp256k1KeyPair.publicKey
            try {
                testApplication {
                    application { installBrowserApi(harness.deps) }
                    val response =
                        apiClient.post("/api/dm/${hexOf(peer)}") {
                            contentType(ContentType.Application.Json)
                            setBody(
                                json.encodeToString(
                                    NewDmRequest(
                                        body = "hi",
                                        attachments =
                                            listOf(
                                                NewDmAttachmentRequest(
                                                    name = "a.txt",
                                                    mime = "text/plain",
                                                    contentBase64 = "not-valid-base64!!!",
                                                ),
                                            ),
                                    ),
                                ),
                            )
                        }
                    response.status shouldBe HttpStatusCode.BadRequest
                }
                harness.dmStore.historyFor(peer).size shouldBe 0
            } finally {
                harness.stop()
            }
        }

        test("POST /api/dm/{peerHex} rejects an oversized attachment name with 400") {
            val harness = DmTestHarness()
            val peer = DualKeyIdentity.generate().secp256k1KeyPair.publicKey
            try {
                testApplication {
                    application { installBrowserApi(harness.deps) }
                    val response =
                        apiClient.post("/api/dm/${hexOf(peer)}") {
                            contentType(ContentType.Application.Json)
                            setBody(
                                json.encodeToString(
                                    NewDmRequest(
                                        body = "hi",
                                        attachments =
                                            listOf(
                                                NewDmAttachmentRequest(
                                                    name = "a".repeat(DmContentCodec.MAX_ATTACHMENT_NAME_BYTES + 1),
                                                    mime = "text/plain",
                                                    contentBase64 = "AAAA",
                                                ),
                                            ),
                                    ),
                                ),
                            )
                        }
                    response.status shouldBe HttpStatusCode.BadRequest
                }
                harness.dmStore.historyFor(peer).size shouldBe 0
            } finally {
                harness.stop()
            }
        }

        test("POST /api/dm/{peerHex} rejects an oversized attachment mime with 400") {
            val harness = DmTestHarness()
            val peer = DualKeyIdentity.generate().secp256k1KeyPair.publicKey
            try {
                testApplication {
                    application { installBrowserApi(harness.deps) }
                    val response =
                        apiClient.post("/api/dm/${hexOf(peer)}") {
                            contentType(ContentType.Application.Json)
                            setBody(
                                json.encodeToString(
                                    NewDmRequest(
                                        body = "hi",
                                        attachments =
                                            listOf(
                                                NewDmAttachmentRequest(
                                                    name = "a.txt",
                                                    mime = "x".repeat(DmContentCodec.MAX_ATTACHMENT_MIME_BYTES + 1),
                                                    contentBase64 = "AAAA",
                                                ),
                                            ),
                                    ),
                                ),
                            )
                        }
                    response.status shouldBe HttpStatusCode.BadRequest
                }
                harness.dmStore.historyFor(peer).size shouldBe 0
            } finally {
                harness.stop()
            }
        }

        test("POST /api/dm/{peerHex} rejects an attachment exceeding the upload cap with 400 and no orphaned blob") {
            val harness = DmTestHarness()
            val peer = DualKeyIdentity.generate().secp256k1KeyPair.publicKey
            try {
                val oversized = ByteArray((MAX_DM_ATTACHMENT_UPLOAD_BYTES + 1).toInt())
                val oversizedBase64 = Base64.getEncoder().encodeToString(oversized)
                testApplication {
                    application { installBrowserApi(harness.deps) }
                    val response =
                        apiClient.post("/api/dm/${hexOf(peer)}") {
                            contentType(ContentType.Application.Json)
                            setBody(
                                json.encodeToString(
                                    NewDmRequest(
                                        body = "hi",
                                        attachments =
                                            listOf(
                                                NewDmAttachmentRequest(
                                                    name = "big.bin",
                                                    mime = "application/octet-stream",
                                                    contentBase64 = oversizedBase64,
                                                ),
                                            ),
                                    ),
                                ),
                            )
                        }
                    response.status shouldBe HttpStatusCode.BadRequest
                }
                harness.dmStore.historyFor(peer).size shouldBe 0
            } finally {
                harness.stop()
            }
        }

        // Wave Q21: the normal mode is unchanged - the anonymity-mode attachment limit (about 4 MiB) does not apply
        // here, the 16 MiB route limit still does, and the download still goes through the local blockstore /
        // DmAttachmentFetcher.fetchAndDecrypt (see the decrypt test above).
        test(
            "Q21: normal mode keeps the 16 MiB limit; an attachment above the anonymity limit is not refused as too large",
        ) {
            val harness = DmTestHarness()
            val peer = DualKeyIdentity.generate().secp256k1KeyPair.publicKey
            try {
                testApplication {
                    application { installBrowserApi(harness.deps) }
                    val content =
                        java.util.Base64.getEncoder().encodeToString(
                            ByteArray(
                                MAX_ANONYMOUS_DM_ATTACHMENT_BYTES + 1,
                            ),
                        )
                    val response =
                        apiClient.post("/api/dm/${hexOf(peer)}") {
                            contentType(ContentType.Application.Json)
                            setBody(
                                json.encodeToString(
                                    NewDmRequest(
                                        body = "hi",
                                        attachments =
                                            listOf(
                                                NewDmAttachmentRequest("a.bin", "application/octet-stream", content),
                                            ),
                                    ),
                                ),
                            )
                        }
                    // the unknown recipient makes the send fail exactly like without an attachment
                    response.status shouldBe HttpStatusCode.BadGateway
                    response.bodyAsText() shouldBe """{"error":"dm-send-failed"}"""
                }
                harness.deps.dm!!.anonymousAttachments shouldBe null
            } finally {
                harness.stop()
            }
        }

        test("a BrowserApiDependencies with dm = null installs no /api/dm routes") {
            val identity = DualKeyIdentity.generate()
            val node = LapisNode.create(identity)
            node.start(bootstrapPeers = emptyList())
            val storage = NabuStorage.attach(node, Files.createTempDirectory("dm-api-routing-test-no-dm"))
            val pubsub = GossipPubSub.attach(node)
            val veritas = VeritasGossip.attach(pubsub, storage)
            val virtus = LtrGossip.attach(pubsub, storage)
            val karma = KarmaGossip.attach(pubsub, storage)
            val posts = PostAnnouncementGossip.attach(pubsub, storage)
            val karmaAnchorCache = KarmaAnchorCache(DmTestNoAnchorSource)
            val mailInbox = InboxGossip.attach(pubsub, storage, identity.secp256k1KeyPair.publicKey)
            val mailSender = MailSender(pubsub, storage)
            val sentFolder = SentFolder()
            val deps =
                BrowserApiDependencies(
                    TEST_API_TOKEN,
                    identity,
                    node,
                    storage,
                    veritas,
                    virtus,
                    karma,
                    posts,
                    karmaAnchorCache,
                    mailInbox,
                    mailSender,
                    sentFolder,
                )
            try {
                testApplication {
                    application { installBrowserApi(deps) }
                    val response = apiClient.get("/api/dm")
                    response.status shouldBe HttpStatusCode.NotFound
                }
            } finally {
                mailInbox.stop()
                posts.stop()
                karma.stop()
                virtus.stop()
                veritas.stop()
                pubsub.stop()
                storage.stop()
                runCatching { node.stop() }
            }
        }

        // Wave Q21-DF: forwarding in normal mode. Sources are injected into the store, their blobs are local.
        test("forward: new refs are sent and recorded, the copy downloads to the original plaintext") {
            val h = DmTestHarness()
            try {
                val source = DualKeyIdentity.generate().secp256k1KeyPair.publicKey
                val target = h.forwardRecipient()
                val original = h.putEncryptedAttachment("forwarded text".toByteArray())
                h.inbound(source, 1_000, listOf(original))
                testApplication {
                    application { installBrowserApi(h.deps) }
                    val response =
                        apiClient.forward(
                            target,
                            forwardBody(source, 1_000, listOf(original.cid.toString())),
                        )
                    response.status shouldBe HttpStatusCode.OK
                    val parsed = json.decodeFromString<DmForwardResponse>(response.bodyAsText())
                    parsed.attachments shouldBe 1
                    parsed.route shouldBe "direct"
                    val sent = h.dmStore.historyFor(target).single()
                    val fresh = sent.content.attachments.single()
                    (fresh.cid == original.cid) shouldBe false
                    fresh.encryptionKey.contentEquals(original.encryptionKey) shouldBe false
                    apiClient
                        .get(
                            "/api/dm/attachment/${hexOf(target)}/${fresh.cid}",
                        ) { header("Sec-Fetch-Site", "same-origin") }
                        .bodyAsText() shouldBe "forwarded text"
                }
            } finally {
                h.stop()
            }
        }

        test("forward: guards, strict body and source checks; nothing is sent") {
            val h = DmTestHarness()
            try {
                val source = DualKeyIdentity.generate().secp256k1KeyPair.publicKey
                val target = h.forwardRecipient()
                val ref = h.putEncryptedAttachment("a".toByteArray())
                val foreign = h.putEncryptedAttachment("b".toByteArray())
                val cid = ref.cid.toString()
                h.inbound(source, 1_000, listOf(ref))
                h.inbound(source, 2_000, emptyList())
                h.inbound(source, 2_000, emptyList())
                h.inbound(source, 3_000, listOf(foreign), quarantined = true)
                h.dmStore.recordOutbound(source, DmContent("own", listOf(ref)), DmDeliveryState.SENT, 4_000)
                val valid = forwardBody(source, 1_000, listOf(cid))
                testApplication {
                    application { installBrowserApi(h.deps) }
                    apiClient
                        .forward(
                            target,
                            valid,
                        ) { header(HttpHeaders.Origin, "https://attacker.example") }
                        .status shouldBe
                        HttpStatusCode.Forbidden
                    apiClient.forward(target, valid) { header("Sec-Fetch-Site", "cross-site") }.status shouldBe
                        HttpStatusCode.Forbidden
                    apiClient.forward(target, valid) { header(HttpHeaders.Host, "evil.example") }.status.value shouldBe
                        421
                    // not JSON: never accepted
                    val form =
                        apiClient.post("/api/dm/${hexOf(target)}/forward") {
                            contentType(ContentType.Text.Plain)
                            setBody(valid)
                        }
                    form.status shouldBe HttpStatusCode.BadRequest
                    for (extra in listOf("key", "name")) {
                        apiClient.forward(target, valid.dropLast(1) + ",\"$extra\":\"x\"}").status shouldBe
                            HttpStatusCode.BadRequest
                    }

                    suspend fun expect(
                        body: String,
                        status: HttpStatusCode,
                        code: String,
                    ) {
                        val response = apiClient.forward(target, body)
                        response.status shouldBe status
                        response.bodyAsText() shouldBe """{"error":"$code"}"""
                    }
                    val notFound = "forward-source-not-found"
                    expect(forwardBody(source, 999, listOf(cid)), HttpStatusCode.NotFound, notFound)
                    expect(forwardBody(source, 2_000, emptyList()), HttpStatusCode.NotFound, notFound)
                    expect(
                        forwardBody(source, 1_000, listOf(foreign.cid.toString())),
                        HttpStatusCode.NotFound,
                        notFound,
                    )
                    expect(forwardBody(source, 4_000, listOf(cid)), HttpStatusCode.NotFound, notFound)
                    expect(forwardBody(source, 1_000, listOf("nonsense")), HttpStatusCode.NotFound, notFound)
                    expect(
                        forwardBody(source, 3_000, listOf(foreign.cid.toString())),
                        HttpStatusCode.Conflict,
                        "forward-source-quarantined",
                    )
                    expect(
                        forwardBody(source, 1_000, List(5) { cid }),
                        HttpStatusCode.PayloadTooLarge,
                        "too-many-attachments",
                    )
                    apiClient.forward(target, forwardBody(source, 1_000, listOf(cid, cid))).status shouldBe
                        HttpStatusCode.BadRequest
                    apiClient
                        .forward(
                            target,
                            forwardBody(source, 1_000, listOf(cid), "x".repeat(40_000)),
                        ).status shouldBe
                        HttpStatusCode.BadRequest
                    h.dmStore.historyFor(target).size shouldBe 0

                    // "Accept" lifts the quarantine although the entry keeps its flag
                    h.dmAcceptedContacts.accept(source)
                    // ... and the history no longer reports it, so the page offers "Forward" again
                    val history = apiClient.get("/api/dm/${hexOf(source)}").bodyAsText()
                    json.decodeFromString<List<DmMessageResponse>>(history).none { it.quarantined } shouldBe true
                    apiClient
                        .forward(
                            target,
                            forwardBody(source, 3_000, listOf(foreign.cid.toString())),
                        ).status shouldBe
                        HttpStatusCode.OK
                }
            } finally {
                h.stop()
            }
        }

        test("forward: a failing send is 502 dm-send-failed and records nothing") {
            val h = DmTestHarness()
            try {
                val source = DualKeyIdentity.generate().secp256k1KeyPair.publicKey
                // no prekey bundle known: sendAuto throws after the attachments were sealed again
                val unknown = DualKeyIdentity.generate().secp256k1KeyPair.publicKey
                val ref = h.putEncryptedAttachment("a".toByteArray())
                h.inbound(source, 1_000, listOf(ref))
                testApplication {
                    application { installBrowserApi(h.deps) }
                    val response = apiClient.forward(unknown, forwardBody(source, 1_000, listOf(ref.cid.toString())))
                    response.status shouldBe HttpStatusCode.BadGateway
                    response.bodyAsText() shouldBe """{"error":"dm-send-failed"}"""
                }
                h.dmStore.historyFor(unknown).size shouldBe 0
            } finally {
                h.stop()
            }
        }
        test("POST /api/dm/{peerHex}/remove removes a contact, keeps the history, and is idempotent") {
            val h = DmTestHarness()
            try {
                val peer = DualKeyIdentity.generate().secp256k1KeyPair.publicKey
                val other = DualKeyIdentity.generate().secp256k1KeyPair.publicKey
                val ref = h.putEncryptedAttachment("quarantined".toByteArray())
                h.inbound(peer, 1_000, emptyList())
                h.inbound(peer, 2_000, listOf(ref), quarantined = true)
                h.dmAcceptedContacts.accept(peer)
                h.dmAcceptedContacts.accept(other)
                val target = h.forwardRecipient()
                testApplication {
                    application { installBrowserApi(h.deps) }

                    suspend fun history() = apiClient.get("/api/dm/${hexOf(peer)}").bodyAsText()

                    suspend fun conversations() =
                        json.decodeFromString<List<DmConversationSummary>>(apiClient.get("/api/dm").bodyAsText())

                    val before = history()
                    json.decodeFromString<List<DmMessageResponse>>(before).none { it.quarantined } shouldBe true
                    conversations().single().accepted shouldBe true

                    val first =
                        apiClient.post("/api/dm/${hexOf(peer)}/remove") {
                            contentType(ContentType.Application.Json)
                            setBody("{}")
                        }
                    first.status shouldBe HttpStatusCode.OK
                    json.decodeFromString<DmRemoveResponse>(first.bodyAsText()) shouldBe
                        DmRemoveResponse(hexOf(peer), true)
                    h.dmAcceptedContacts.isAccepted(peer) shouldBe false
                    h.dmAcceptedContacts.isAccepted(other) shouldBe true
                    conversations().single().accepted shouldBe false

                    // The history is untouched; the formerly quarantined entry is reported as quarantined again.
                    val after = json.decodeFromString<List<DmMessageResponse>>(history())
                    after.size shouldBe 2
                    after.map { it.body } shouldBe
                        json.decodeFromString<List<DmMessageResponse>>(before).map { it.body }
                    after.count { it.quarantined } shouldBe 1
                    apiClient.forward(target, forwardBody(peer, 2_000, listOf(ref.cid.toString()))).status shouldBe
                        HttpStatusCode.Conflict

                    val second =
                        apiClient.post("/api/dm/${hexOf(peer)}/remove") {
                            contentType(ContentType.Application.Json)
                            setBody("{}")
                        }
                    second.status shouldBe HttpStatusCode.OK
                    json.decodeFromString<DmRemoveResponse>(second.bodyAsText()).removed shouldBe false

                    // Accepting again restores everything.
                    apiClient
                        .post("/api/dm/${hexOf(peer)}/accept") {
                            contentType(ContentType.Application.Json)
                            setBody("{}")
                        }.status shouldBe HttpStatusCode.OK
                    conversations().single().accepted shouldBe true
                    json.decodeFromString<List<DmMessageResponse>>(history()).none { it.quarantined } shouldBe true
                }
            } finally {
                h.stop()
            }
        }

        test("POST /api/dm/{peerHex}/remove of an unknown peer is 200 removed=false") {
            val h = DmTestHarness()
            try {
                val peer = DualKeyIdentity.generate().secp256k1KeyPair.publicKey
                testApplication {
                    application { installBrowserApi(h.deps) }
                    val response =
                        apiClient.post("/api/dm/${hexOf(peer)}/remove") {
                            contentType(ContentType.Application.Json)
                            setBody("{}")
                        }
                    response.status shouldBe HttpStatusCode.OK
                    json.decodeFromString<DmRemoveResponse>(response.bodyAsText()).removed shouldBe false
                }
            } finally {
                h.stop()
            }
        }

        test(
            "POST /api/dm/{peerHex}/remove: invalid key 400, no JSON body is not 200, foreign origin/host/site refused",
        ) {
            val h = DmTestHarness()
            try {
                val peer = DualKeyIdentity.generate().secp256k1KeyPair.publicKey
                h.dmAcceptedContacts.accept(peer)
                testApplication {
                    application { installBrowserApi(h.deps) }
                    val path = "/api/dm/${hexOf(peer)}/remove"
                    apiClient
                        .post("/api/dm/not-hex/remove") {
                            contentType(ContentType.Application.Json)
                            setBody("{}")
                        }.status shouldBe HttpStatusCode.BadRequest
                    apiClient
                        .post(path) {
                            contentType(ContentType.Text.Plain)
                            setBody("{}")
                        }.status shouldNotBe HttpStatusCode.OK
                    apiClient
                        .post(path) {
                            contentType(ContentType.Application.FormUrlEncoded)
                            setBody("a=b")
                        }.status shouldNotBe HttpStatusCode.OK
                    apiClient.post(path).status shouldNotBe HttpStatusCode.OK
                    apiClient
                        .post(path) {
                            contentType(ContentType.Application.Json)
                            setBody("")
                        }.status shouldNotBe HttpStatusCode.OK
                    h.dmAcceptedContacts.isAccepted(peer) shouldBe true
                    val guards: List<io.ktor.client.request.HttpRequestBuilder.() -> Unit> =
                        listOf(
                            { header(HttpHeaders.Host, "evil.example:7878") },
                            { header(HttpHeaders.Origin, "https://attacker.example") },
                            { header("Sec-Fetch-Site", "cross-site") },
                            { header("Sec-Fetch-Site", "same-site") },
                        )
                    for (guard in guards) {
                        val response =
                            apiClient.post(path) {
                                contentType(ContentType.Application.Json)
                                setBody("{}")
                                guard()
                            }
                        (response.status.value == 403 || response.status.value == 421) shouldBe true
                        h.dmAcceptedContacts.isAccepted(peer) shouldBe true
                    }
                }
                h.dmAcceptedContacts.isAccepted(peer) shouldBe true
            } finally {
                h.stop()
            }
        }
    })
