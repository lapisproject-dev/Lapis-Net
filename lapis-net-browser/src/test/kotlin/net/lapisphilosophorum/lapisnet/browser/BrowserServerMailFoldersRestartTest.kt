package net.lapisphilosophorum.lapisnet.browser

import io.ipfs.cid.Cid
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import kotlinx.serialization.json.Json
import net.lapisphilosophorum.lapisnet.dm.DmContent
import net.lapisphilosophorum.lapisnet.dm.DmDeliveryState
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
import net.lapisphilosophorum.lapisnet.mail.EncryptedFileMailFolderStore
import net.lapisphilosophorum.lapisnet.mail.InboxAnonymousSink
import net.lapisphilosophorum.lapisnet.mail.MailFrameCodec
import net.lapisphilosophorum.lapisnet.mail.MessageBody
import net.lapisphilosophorum.lapisnet.mail.MessageBodyCodec
import net.lapisphilosophorum.lapisnet.mail.MessageEnvelope
import net.lapisphilosophorum.lapisnet.mail.MessageEnvelopeCodec
import net.lapisphilosophorum.lapisnet.mail.SentFolder
import net.lapisphilosophorum.lapisnet.networking.config.AnonymityMode
import net.lapisphilosophorum.lapisnet.networking.config.NodeWiringOptions
import net.lapisphilosophorum.lapisnet.networking.dcutr.HolePunchMode
import java.nio.file.Files
import java.nio.file.Path
import java.util.Base64
import kotlin.io.path.listDirectoryEntries
import kotlin.io.path.name
import kotlin.time.Duration.Companion.seconds

private val json = Json { ignoreUnknownKeys = true }

private fun get(
    server: BrowserServer,
    path: String,
): String {
    val (status, body) =
        rawHttp(
            server.boundPort,
            "GET",
            path,
            mapOf(
                "Host" to "127.0.0.1:${server.boundPort}",
                "Sec-Fetch-Site" to "none",
            ),
        )
    status shouldBe 200
    return body
}

private fun list(
    server: BrowserServer,
    path: String,
): List<MailSummaryResponse> = json.decodeFromString(get(server, path))

private fun send(
    server: BrowserServer,
    request: NewMailRequest,
): String {
    val headers =
        mapOf(
            "Host" to "127.0.0.1:${server.boundPort}",
            "Origin" to "http://127.0.0.1:${server.boundPort}",
            "Content-Type" to "application/json",
        )
    val (status, body) =
        rawHttp(
            server.boundPort,
            "POST",
            "/api/mail",
            headers,
            json.encodeToString(NewMailRequest.serializer(), request),
        )
    status shouldBe 200
    return json.decodeFromString<NewMailResponse>(body).cid
}

/** Delivers a mail into the inbox the way a circuit does; no network. */
private fun deliver(
    server: BrowserServer,
    recipient: Secp256k1PublicKey,
    subject: String,
) {
    val body = MessageBodyCodec.encode(MessageBody(subject = subject, body = "text of $subject"))
    val envelope =
        MessageEnvelope.create(Secp256k1KeyPair.generate(), listOf(recipient), MessageBodyCodec.cidFor(body))
    InboxAnonymousSink(server.mailInboxForTesting, server.storageForTesting) { null }
        .acceptAnonymousMail(MailFrameCodec.encode(MessageEnvelopeCodec.encode(envelope), body), emptyList())
}

private fun contentsOf(directory: Path): Map<String, List<Byte>> =
    directory.listDirectoryEntries().associate { it.name to Files.readAllBytes(it).toList() }

/** Inbox and sent folder of a [BrowserServer] across restarts on the same data directory. */
class BrowserServerMailFoldersRestartTest :
    FunSpec({
        test("inbox, sent mail, thread and attachment keys survive a restart").config(timeout = 120.seconds) {
            val identity = DualKeyIdentity.generate()
            val own = identity.secp256k1KeyPair.publicKey
            val dataDirectory = Files.createTempDirectory("mail-folders-restart")
            val recipient = DualKeyIdentity.generate().secp256k1KeyPair.publicKey
            val inbox: List<MailSummaryResponse>
            val sent: List<MailSummaryResponse>
            val sentCid: String
            val first = startWiredTestServer(identity, dataDirectory = dataDirectory)
            try {
                deliver(first, own, "received")
                sentCid =
                    send(
                        first,
                        NewMailRequest(
                            recipientsHex = listOf(hexOfKey(recipient)),
                            subject = "sent",
                            body = "with attachment",
                            attachments =
                                listOf(
                                    NewMailAttachmentRequest(
                                        "a.txt",
                                        "text/plain",
                                        Base64.getEncoder().encodeToString("attached".toByteArray()),
                                        encrypt = true,
                                    ),
                                ),
                            encryption = "HYBRID_ECIES",
                        ),
                    )
                inbox = list(first, "/api/mail")
                sent = list(first, "/api/mail/sent")
                inbox.map { it.subject } shouldBe listOf("received")
                sent.map { it.subject } shouldBe listOf("sent")
            } finally {
                first.stop()
            }

            val attachmentCid: Cid
            val second = startWiredTestServer(identity, dataDirectory = dataDirectory)
            try {
                list(second, "/api/mail") shouldBe inbox
                list(second, "/api/mail/sent") shouldBe sent
                val thread = json.decodeFromString<MailThreadNodeResponse>(get(second, "/api/mail/thread/$sentCid"))
                thread.summary.cid shouldBe sentCid
                attachmentCid =
                    Cid.decode(
                        sent
                            .single()
                            .attachments
                            .single()
                            .cid,
                    )
                get(second, "/api/mail/attachment/$attachmentCid") shouldBe "attached"
            } finally {
                second.stop()
            }

            val folder = SentFolder()
            EncryptedFileMailFolderStore
                .openAndRestoreSent(dataDirectory.resolve(MAIL_SENT_DIRECTORY), identity.secp256k1KeyPair, folder)
                .use {
                    val third = startWiredTestServer(identity, persistMailFolders = false)
                    try {
                        BrowserOutboundAttachmentSource(third.dmStoreForTesting, folder, { null })
                            .find(attachmentCid)
                            .shouldNotBeNull()
                    } finally {
                        third.stop()
                    }
                }
        }

        test("the inbox of anonymity mode survives a restart").config(timeout = 120.seconds) {
            val identity = DualKeyIdentity.generate()
            val dataDirectory = Files.createTempDirectory("mail-folders-anonymous")
            val config =
                BrowserConfig(NodeWiringOptions(anonymity = AnonymityMode.ON, holePunching = HolePunchMode.OFF))
            val first = startWiredTestServer(identity, config = config, dataDirectory = dataDirectory)
            try {
                first.mailInboxForTesting.subscribed shouldBe false
                deliver(first, identity.secp256k1KeyPair.publicKey, "over a circuit")
            } finally {
                first.stop()
            }
            val second = startWiredTestServer(identity, config = config, dataDirectory = dataDirectory)
            try {
                list(second, "/api/mail").map { it.subject } shouldBe listOf("over a circuit")
            } finally {
                second.stop()
            }
        }

        test("an inbox flood leaves the sent folder and the DM history alone").config(timeout = 120.seconds) {
            val identity = DualKeyIdentity.generate()
            val own = identity.secp256k1KeyPair.publicKey
            val dataDirectory = Files.createTempDirectory("mail-folders-flood")
            val peer = DualKeyIdentity.generate().secp256k1KeyPair.publicKey
            val history = dataDirectory.resolve(DM_HISTORY_DIRECTORY)
            val sentDirectory = dataDirectory.resolve(MAIL_SENT_DIRECTORY)
            val first = startWiredTestServer(identity, dataDirectory = dataDirectory)
            try {
                first.dmStoreForTesting.recordOutbound(peer, DmContent("mine"), DmDeliveryState.SENT)
                send(first, NewMailRequest(listOf(hexOfKey(peer)), "mine", "mine"))
            } finally {
                first.stop()
            }
            val historyBefore = contentsOf(history)
            val sentBefore = contentsOf(sentDirectory)
            sentBefore.size shouldBe 2

            val second = startWiredTestServer(identity, dataDirectory = dataDirectory)
            try {
                repeat(300) { deliver(second, own, "spam $it") }
            } finally {
                second.stop()
            }
            contentsOf(history) shouldBe historyBefore
            contentsOf(sentDirectory) shouldBe sentBefore
            contentsOf(dataDirectory.resolve(MAIL_INBOX_DIRECTORY)).size shouldBe 301
        }

        test("without persistence no mail directory is created").config(timeout = 120.seconds) {
            val identity = DualKeyIdentity.generate()
            val dataDirectory = Files.createTempDirectory("mail-folders-off")
            val server = startWiredTestServer(identity, dataDirectory = dataDirectory, persistMailFolders = false)
            try {
                server.mailInboxStoreForTesting.shouldBeNull()
                deliver(server, identity.secp256k1KeyPair.publicKey, "volatile")
                send(server, NewMailRequest(listOf(hexOfKey(identity.secp256k1KeyPair.publicKey)), "s", "b"))
            } finally {
                server.stop()
            }
            Files.exists(dataDirectory.resolve(MAIL_INBOX_DIRECTORY)) shouldBe false
            Files.exists(dataDirectory.resolve(MAIL_SENT_DIRECTORY)) shouldBe false
        }
    })
