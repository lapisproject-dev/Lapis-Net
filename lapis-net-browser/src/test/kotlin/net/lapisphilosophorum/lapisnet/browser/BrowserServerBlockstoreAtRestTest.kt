package net.lapisphilosophorum.lapisnet.browser

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.booleans.shouldBeFalse
import io.kotest.matchers.booleans.shouldBeTrue
import io.kotest.matchers.collections.shouldNotBeEmpty
import io.kotest.matchers.shouldBe
import kotlinx.serialization.json.Json
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
import net.lapisphilosophorum.lapisnet.mail.InboxAnonymousSink
import net.lapisphilosophorum.lapisnet.mail.MailFrameCodec
import net.lapisphilosophorum.lapisnet.mail.MessageBody
import net.lapisphilosophorum.lapisnet.mail.MessageBodyCodec
import net.lapisphilosophorum.lapisnet.mail.MessageEnvelope
import net.lapisphilosophorum.lapisnet.mail.MessageEnvelopeCodec
import java.nio.file.Files
import java.nio.file.Path
import java.util.Base64
import kotlin.time.Duration.Companion.seconds

private val json = Json { ignoreUnknownKeys = true }

private fun apiGet(
    server: BrowserServer,
    path: String,
): String {
    val (status, body) =
        rawHttp(
            server.boundPort,
            "GET",
            path,
            mapOf("Host" to "127.0.0.1:${server.boundPort}", "Sec-Fetch-Site" to "none"),
        )
    status shouldBe 200
    return body
}

private fun apiSend(
    server: BrowserServer,
    request: NewMailRequest,
) {
    val headers =
        mapOf(
            "Host" to "127.0.0.1:${server.boundPort}",
            "Origin" to "http://127.0.0.1:${server.boundPort}",
            "Content-Type" to "application/json",
        )
    val (status, _) =
        rawHttp(
            server.boundPort,
            "POST",
            "/api/mail",
            headers,
            json.encodeToString(NewMailRequest.serializer(), request),
        )
    status shouldBe 200
}

private fun deliverAnonymously(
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

/** Every byte of every file below the two block directories of [dataDirectory] (served and unserved). */
private fun blockFiles(dataDirectory: Path): List<ByteArray> {
    val privateDirectory = dataDirectory.resolveSibling(dataDirectory.fileName.toString() + "-private")
    return listOf(dataDirectory, privateDirectory).flatMap { root ->
        val blocks = root.resolve("blocks")
        if (!Files.isDirectory(blocks)) {
            emptyList()
        } else {
            Files.walk(blocks).use { stream ->
                stream.filter { Files.isRegularFile(it) }.map { Files.readAllBytes(it) }.toList()
            }
        }
    }
}

private fun contains(
    haystack: ByteArray,
    needle: String,
): Boolean {
    val n = needle.toByteArray()
    outer@ for (i in 0..haystack.size - n.size) {
        for (j in n.indices) if (haystack[i + j] != n[j]) continue@outer
        return true
    }
    return false
}

/**
 * The BrowserServer hands its identity to the storage: what a mail leaves in the blockstore (body, envelope,
 * attachment blob, and the key of the attachment in a plaintext body) is ciphertext on disk, also in the unserved store.
 * This is also the guard that the production wiring really encrypts.
 */
class BrowserServerBlockstoreAtRestTest :
    FunSpec({
        test(
            "an unencrypted mail with an attachment leaves no plaintext in any block file, and survives a restart",
        ).config(
            timeout = 180.seconds,
        ) {
            val identity = DualKeyIdentity.generate()
            val dataDirectory = Files.createTempDirectory("blockstore-at-rest-e2e")
            val recipient = DualKeyIdentity.generate().secp256k1KeyPair.publicKey
            val first = startWiredTestServer(identity, dataDirectory = dataDirectory)
            try {
                apiSend(
                    first,
                    NewMailRequest(
                        recipientsHex = listOf(hexOfKey(recipient)),
                        subject = "SUBJECT-MARKER-4711",
                        body = "BODY-MARKER-4711",
                        attachments =
                            listOf(
                                NewMailAttachmentRequest(
                                    "ATTACHMENT-NAME-4711.txt",
                                    "text/plain",
                                    Base64.getEncoder().encodeToString("ATTACHMENT-MARKER-4711".toByteArray()),
                                    encrypt = true,
                                ),
                            ),
                        encryption = "NONE",
                    ),
                )
                deliverAnonymously(first, identity.secp256k1KeyPair.publicKey, "ANON-SUBJECT-MARKER-4711")
            } finally {
                first.stop()
            }
            val files = blockFiles(dataDirectory)
            files.shouldNotBeEmpty()
            for (marker in listOf(
                "SUBJECT-MARKER",
                "BODY-MARKER",
                "ATTACHMENT-MARKER",
                "ATTACHMENT-NAME",
                "ANON-SUBJECT",
            )) {
                files.any { contains(it, marker) }.shouldBeFalse()
            }
            files.all { it.size > 4 && String(it, 0, 4, Charsets.US_ASCII) == "LNBK" }.shouldBeTrue()

            val second = startWiredTestServer(identity, dataDirectory = dataDirectory)
            try {
                val sent = apiGet(second, "/api/mail/sent")
                sent.contains("SUBJECT-MARKER-4711").shouldBeTrue()
                val inbox = apiGet(second, "/api/mail")
                inbox.contains("ANON-SUBJECT-MARKER-4711").shouldBeTrue()
            } finally {
                second.stop()
            }
        }
    })
