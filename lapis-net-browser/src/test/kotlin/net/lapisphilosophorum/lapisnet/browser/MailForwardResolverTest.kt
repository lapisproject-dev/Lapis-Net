package net.lapisphilosophorum.lapisnet.browser

import ch.qos.logback.classic.Level
import ch.qos.logback.classic.Logger
import ch.qos.logback.classic.spi.ILoggingEvent
import ch.qos.logback.core.read.ListAppender
import io.ipfs.cid.Cid
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldNotContain
import io.ktor.http.HttpStatusCode
import net.lapisphilosophorum.lapisnet.dmonion.attachment.AnonymousAttachmentLimits
import net.lapisphilosophorum.lapisnet.dmonion.attachment.AttachmentFetchClient
import net.lapisphilosophorum.lapisnet.dmonion.attachment.AttachmentFetchFailure
import net.lapisphilosophorum.lapisnet.dmonion.attachment.AttachmentFetchResult
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
import net.lapisphilosophorum.lapisnet.mail.AttachmentRef
import net.lapisphilosophorum.lapisnet.mail.EncryptedAttachmentBlobCodec
import net.lapisphilosophorum.lapisnet.mail.MailAttachmentCipher
import net.lapisphilosophorum.lapisnet.mail.MessageBodyCodec
import org.slf4j.LoggerFactory
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

private class MemoryBlobs : AttachmentBlobStore {
    val map = ConcurrentHashMap<Cid, ByteArray>()

    override fun getLocal(cid: Cid): ByteArray? = map[cid]

    override fun putUnserved(bytes: ByteArray) {
        map[rawCidOf(bytes)] = bytes
    }

    override fun getThroughRemote(
        cid: Cid,
        timeout: Duration,
    ): ByteArray? = null
}

/** Never answers; records whether the caller cancelled the future (the stream would be closed then). */
private class HangingClient : AttachmentFetchClient {
    val calls = AtomicInteger()
    val cancelled = AtomicInteger()

    override fun fetch(
        sender: Secp256k1PublicKey,
        cid: Cid,
        attachmentKey: ByteArray,
        maxBytes: Int,
    ): CompletableFuture<AttachmentFetchResult> {
        calls.incrementAndGet()
        val future = CompletableFuture<AttachmentFetchResult>()
        future.whenComplete { _, _ -> if (future.isCancelled) cancelled.incrementAndGet() }
        return future
    }
}

private class Sealed(
    val ref: AttachmentRef,
    val blob: ByteArray,
    val plaintext: ByteArray,
)

private fun sealedAttachment(
    plaintext: ByteArray,
    declaredSize: Long = plaintext.size.toLong(),
): Sealed {
    val encrypted = MailAttachmentCipher.encrypt(plaintext)
    val blob = EncryptedAttachmentBlobCodec.encode(encrypted.blob)
    return Sealed(
        AttachmentRef(rawCidOf(blob), "doc.txt", "text/plain", declaredSize, encryptionKey = encrypted.key),
        blob,
        plaintext,
    )
}

class MailForwardResolverTest :
    FunSpec({
        val me = Secp256k1KeyPair.generate().publicKey
        val origin = Secp256k1KeyPair.generate().publicKey

        class Setup(
            val client: ScriptedAttachmentClient = ScriptedAttachmentClient(),
            val store: MemoryBlobs = MemoryBlobs(),
            deadline: Duration = 30.seconds,
            fetchClient: AttachmentFetchClient = client,
            withFetcher: Boolean = true,
        ) {
            val resolver =
                MailForwardResolver(
                    local = { store.getLocal(it) },
                    putUnserved = { bytes ->
                        store.putUnserved(bytes)
                        rawCidOf(bytes)
                    },
                    fetcher = if (withFetcher) AnonymousAttachmentFetcher(store, { fetchClient }) else null,
                    localKey = me,
                    deadline = deadline,
                )
        }

        fun refused(outcome: MailForwardResolver.ForwardOutcome): Pair<HttpStatusCode, String> {
            val r = outcome as MailForwardResolver.ForwardOutcome.Refused
            return r.status to r.code
        }

        test("local encrypted attachment: no network, re-sealed under a NEW cid and a NEW key, same plaintext") {
            val s = Setup()
            val att = sealedAttachment("hello forward".toByteArray())
            s.store.map[att.ref.cid] = att.blob
            val out =
                s.resolver.resolve(
                    listOf(ForwardSource(att.ref, origin)),
                ) as MailForwardResolver.ForwardOutcome.Refs
            s.client.calls.get() shouldBe 0
            val fresh = out.refs.single()
            (fresh.cid == att.ref.cid) shouldBe false
            fresh.encryptionKey!!.contentEquals(att.ref.encryptionKey!!) shouldBe false
            fresh.name shouldBe "doc.txt"
            fresh.size shouldBe att.plaintext.size.toLong()
            val stored = s.store.map.getValue(fresh.cid)
            MailAttachmentCipher
                .decrypt(EncryptedAttachmentBlobCodec.decode(stored), fresh.encryptionKey!!)
                .contentEquals(att.plaintext) shouldBe true
        }

        test("not local: fetched from the original sender with the original cid, key and the exact byte limit") {
            val s = Setup()
            val att = sealedAttachment("remote content".toByteArray())
            s.client.next = AttachmentFetchResult.Found(att.blob)
            val out =
                s.resolver.resolve(
                    listOf(ForwardSource(att.ref, origin)),
                ) as MailForwardResolver.ForwardOutcome.Refs
            s.client.calls.get() shouldBe 1
            s.client.senders.single() shouldBe origin
            s.client.maxBytes.single() shouldBe att.plaintext.size + EncryptedAttachmentBlobCodec.OVERHEAD_BYTES
            (out.refs.single().cid == att.ref.cid) shouldBe false
        }

        test(
            "an unencrypted local attachment is sealed under a fresh cid and key (never passed on); a non-local one is a 409",
        ) {
            val s = Setup()
            val bytes = ByteArray(64) { 3 }
            val local = AttachmentRef(rawCidOf(bytes), "p.bin", "x/y", 64)
            s.store.map[local.cid] = bytes
            val out =
                s.resolver.resolve(
                    listOf(ForwardSource(local, origin)),
                ) as MailForwardResolver.ForwardOutcome.Refs
            val fresh = out.refs.single()
            (fresh.cid == local.cid) shouldBe false
            fresh.encryptionKey!!.size shouldBe 32
            fresh.size shouldBe 64L
            MailAttachmentCipher
                .decrypt(EncryptedAttachmentBlobCodec.decode(s.store.map.getValue(fresh.cid)), fresh.encryptionKey!!)
                .contentEquals(bytes) shouldBe true
            val missing = AttachmentRef(rawCidOf(ByteArray(64) { 4 }), "q.bin", "x/y", 64)
            refused(s.resolver.resolve(listOf(ForwardSource(missing, origin)))) shouldBe
                (HttpStatusCode.Conflict to "attachments-unavailable-anonymous")
            s.client.calls.get() shouldBe 0
        }

        test("an unencrypted blob stored in normal mode (served, original cid) is not passed on: fresh cid, unserved") {
            val s = Setup()
            val bytes = "announced under my PeerId".toByteArray()
            val ref = AttachmentRef(rawCidOf(bytes), "a.txt", "text/plain", bytes.size.toLong())
            s.store.map[ref.cid] = bytes
            val out =
                s.resolver.resolve(listOf(ForwardSource(ref, me))) as MailForwardResolver.ForwardOutcome.Refs
            val forwarded = out.refs.single()
            (forwarded.cid == ref.cid) shouldBe false
            (forwarded.encryptionKey != null) shouldBe true
        }

        test("not local and the original sender is this node: 409 without network") {
            val s = Setup()
            val att = sealedAttachment("mine".toByteArray())
            refused(s.resolver.resolve(listOf(ForwardSource(att.ref, me)))) shouldBe
                (HttpStatusCode.Conflict to "attachments-unavailable-anonymous")
            s.client.calls.get() shouldBe 0
        }

        test(
            "fetch failures map to fixed codes: offline 409, timeout 504, rate limit 503, not ready 503, too large 413",
        ) {
            val att = sealedAttachment("x".toByteArray())
            val cases =
                listOf(
                    AttachmentFetchResult.NotFound to (HttpStatusCode.Conflict to "attachments-unavailable-anonymous"),
                    AttachmentFetchResult.Unavailable(AttachmentFetchFailure.NOT_REACHABLE) to
                        (HttpStatusCode.Conflict to "attachments-unavailable-anonymous"),
                    AttachmentFetchResult.Unavailable(AttachmentFetchFailure.MANIPULATED) to
                        (HttpStatusCode.Conflict to "attachments-unavailable-anonymous"),
                    AttachmentFetchResult.Unavailable(AttachmentFetchFailure.TIMEOUT) to
                        (HttpStatusCode.GatewayTimeout to "attachment-fetch-timeout-anonymous"),
                    AttachmentFetchResult.Unavailable(AttachmentFetchFailure.RATE_LIMITED) to
                        (HttpStatusCode.ServiceUnavailable to "rate-limited"),
                    AttachmentFetchResult.Unavailable(AttachmentFetchFailure.NOT_READY) to
                        (HttpStatusCode.ServiceUnavailable to "anonymity-not-ready"),
                    AttachmentFetchResult.Unavailable(AttachmentFetchFailure.TOO_LARGE) to
                        (HttpStatusCode.PayloadTooLarge to "attachment-too-large-anonymous"),
                )
            for ((result, expected) in cases) {
                val s = Setup()
                s.client.next = result
                refused(s.resolver.resolve(listOf(ForwardSource(att.ref, origin)))) shouldBe expected
            }
        }

        test("without a fetcher (anonymity not ready) a missing attachment is 503") {
            val s = Setup(withFetcher = false)
            val att = sealedAttachment("x".toByteArray())
            refused(s.resolver.resolve(listOf(ForwardSource(att.ref, origin)))) shouldBe
                (HttpStatusCode.ServiceUnavailable to "anonymity-not-ready")
        }

        test("bytes that do not hash to the cid are refused and nothing is re-sealed") {
            val s = Setup()
            val att = sealedAttachment("real".toByteArray())
            val other = sealedAttachment("other".toByteArray())
            // a client that (wrongly) hands over a different blob for the cid
            s.client.next = AttachmentFetchResult.Found(other.blob)
            val before = s.store.map.size
            refused(s.resolver.resolve(listOf(ForwardSource(att.ref, origin)))) shouldBe
                (HttpStatusCode.Conflict to "attachments-unavailable-anonymous")
            // the fetcher caches what the client returned; no re-sealed blob was added on top of it
            (s.store.map.size - before <= 1) shouldBe true
        }

        test("a blob that matches the cid but does not decrypt with the key is a 409 and nothing is re-sealed") {
            val s = Setup()
            val att = sealedAttachment("secret".toByteArray())
            val wrongKeyRef =
                AttachmentRef(att.ref.cid, "doc.txt", "text/plain", att.ref.size, encryptionKey = ByteArray(32) { 7 })
            s.store.map[att.ref.cid] = att.blob
            val before = s.store.map.size
            refused(s.resolver.resolve(listOf(ForwardSource(wrongKeyRef, origin)))) shouldBe
                (HttpStatusCode.Conflict to "attachments-unavailable-anonymous")
            s.store.map.size shouldBe before
        }

        test("a plaintext larger than declared is a 409; a declared size above the blob limit is 413 without network") {
            val s = Setup()
            val big = sealedAttachment(ByteArray(100) { 1 }, declaredSize = 10)
            s.store.map[big.ref.cid] = big.blob
            refused(s.resolver.resolve(listOf(ForwardSource(big.ref, origin)))) shouldBe
                (HttpStatusCode.Conflict to "attachments-unavailable-anonymous")
            val huge =
                sealedAttachment("x".toByteArray(), declaredSize = AnonymousAttachmentLimits.MAX_BLOB_BYTES.toLong())
            refused(s.resolver.resolve(listOf(ForwardSource(huge.ref, origin)))) shouldBe
                (HttpStatusCode.PayloadTooLarge to "attachment-too-large-anonymous")
            s.client.calls.get() shouldBe 0
        }

        test("several attachments, the second fails: no refs at all") {
            val s = Setup()
            val first = sealedAttachment("one".toByteArray())
            val second = sealedAttachment("two".toByteArray())
            s.store.map[first.ref.cid] = first.blob
            s.client.next = AttachmentFetchResult.Unavailable(AttachmentFetchFailure.TIMEOUT)
            val out = s.resolver.resolve(listOf(ForwardSource(first.ref, origin), ForwardSource(second.ref, origin)))
            refused(out).second shouldBe "attachment-fetch-timeout-anonymous"
        }

        test("more non-local attachments than MAX_FORWARD_FETCHES are refused without any client call") {
            val s = Setup()
            val sources =
                List(MailForwardResolver.MAX_FORWARD_FETCHES + 1) {
                    ForwardSource(sealedAttachment(ByteArray(8) { _ -> it.toByte() }).ref, origin)
                }
            refused(s.resolver.resolve(sources)) shouldBe (HttpStatusCode.PayloadTooLarge to "mail-too-large-anonymous")
            s.client.calls.get() shouldBe 0
        }

        test("the whole fetch phase has a deadline: 504, and the pending fetch is cancelled") {
            val hanging = HangingClient()
            val s = Setup(deadline = 300.milliseconds, fetchClient = hanging)
            val att = sealedAttachment("slow".toByteArray())
            refused(s.resolver.resolve(listOf(ForwardSource(att.ref, origin)))) shouldBe
                (HttpStatusCode.GatewayTimeout to "attachment-fetch-timeout-anonymous")
            hanging.calls.get() shouldBe 1
            hanging.cancelled.get() shouldBe 1
        }

        test("logs and toString never contain a cid or a key") {
            val s = Setup()
            val att = sealedAttachment("log check".toByteArray())
            s.client.next = AttachmentFetchResult.Found(att.blob)
            val appender = ListAppender<ILoggingEvent>().also { it.start() }
            val root = LoggerFactory.getLogger(Logger.ROOT_LOGGER_NAME) as Logger
            val previous = root.level
            root.level = Level.ALL
            root.addAppender(appender)
            try {
                s.resolver.resolve(listOf(ForwardSource(att.ref, origin)))
                refused(s.resolver.resolve(listOf(ForwardSource(sealedAttachment("n".toByteArray()).ref, me))))
            } finally {
                root.detachAppender(appender)
                root.level = previous
            }
            val keyHex = att.ref.encryptionKey!!.joinToString("") { "%02x".format(it) }
            val logged = appender.list.joinToString("\n") { it.formattedMessage }
            logged shouldNotContain att.ref.cid.toString()
            logged shouldNotContain keyHex
            ForwardSource(att.ref, origin).toString() shouldBe "ForwardSource(REDACTED)"
            MessageBodyCodec.cidFor(att.blob) shouldBe att.ref.cid
        }
    })
