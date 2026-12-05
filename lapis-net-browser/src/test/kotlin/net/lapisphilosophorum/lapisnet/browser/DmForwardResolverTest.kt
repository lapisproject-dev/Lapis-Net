package net.lapisphilosophorum.lapisnet.browser

import ch.qos.logback.classic.Level
import ch.qos.logback.classic.Logger
import ch.qos.logback.classic.spi.ILoggingEvent
import ch.qos.logback.core.read.ListAppender
import io.ipfs.cid.Cid
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.string.shouldNotContain
import net.lapisphilosophorum.lapisnet.dm.DmAttachmentCipher
import net.lapisphilosophorum.lapisnet.dm.DmAttachmentFetcher
import net.lapisphilosophorum.lapisnet.dm.DmAttachmentRef
import net.lapisphilosophorum.lapisnet.dm.EncryptedDmAttachmentBlobCodec
import net.lapisphilosophorum.lapisnet.dmonion.attachment.AttachmentFetchFailure
import net.lapisphilosophorum.lapisnet.dmonion.attachment.AttachmentFetchResult
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
import org.slf4j.LoggerFactory
import java.util.concurrent.ConcurrentHashMap
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds

private class Blobs : AttachmentBlobStore {
    val map = ConcurrentHashMap<Cid, ByteArray>()
    val unserved = mutableListOf<Cid>()
    val served = mutableListOf<Cid>()

    override fun getLocal(cid: Cid): ByteArray? = map[cid]

    override fun putUnserved(bytes: ByteArray) {
        map[rawCidOf(bytes)] = bytes
    }

    override fun getThroughRemote(
        cid: Cid,
        timeout: Duration,
    ): ByteArray? = null
}

private class Att(
    val plaintext: ByteArray,
    declaredSize: Long = plaintext.size.toLong(),
) {
    private val encrypted = DmAttachmentCipher.encrypt(plaintext)
    val blob = EncryptedDmAttachmentBlobCodec.encode(encrypted.blob)
    val ref = DmAttachmentRef(rawCidOf(blob), "secret-name.txt", "text/plain", declaredSize, encrypted.key)
}

class DmForwardResolverTest :
    FunSpec({
        val me = Secp256k1KeyPair.generate().publicKey
        val origin = Secp256k1KeyPair.generate().publicKey

        class Setup(
            anonymous: Boolean,
            withFetcher: Boolean = true,
            core: ForwardFetchCore = ForwardFetchCore(),
            val direct: (Cid) -> ByteArray? = { null },
        ) {
            val blobs = Blobs()
            val client = ScriptedAttachmentClient()
            var directCalls = 0
            val resolver =
                DmForwardResolver(
                    anonymous = anonymous,
                    localKey = me,
                    local = { blobs.getLocal(it) },
                    store = { bytes ->
                        val cid = rawCidOf(bytes)
                        blobs.map[cid] = bytes
                        if (anonymous) blobs.unserved += cid else blobs.served += cid
                        cid
                    },
                    anonymousFetcher = if (withFetcher) AnonymousAttachmentFetcher(blobs, { client }) else null,
                    directFetch = { ref, _, _ ->
                        directCalls++
                        direct(ref.cid)
                    },
                    core = core,
                )

            suspend fun resolve(att: Att) = resolver.resolve(listOf(DmForwardSource(att.ref, origin)))
        }

        fun code(step: ForwardStep<*>): String = (step as ForwardStep.Refused).refusal.code

        for (anonymous in listOf(true, false)) {
            test("fetched, verified and sealed again under a new key and CID (anonymous=$anonymous)") {
                val att = Att("forward me".toByteArray())
                val s = Setup(anonymous, direct = { att.blob })
                s.client.next = AttachmentFetchResult.Found(att.blob)
                val fresh = (s.resolve(att) as ForwardStep.Ok).value.single()
                fresh.cid shouldNotBe att.ref.cid
                fresh.encryptionKey.contentEquals(att.ref.encryptionKey) shouldBe false
                fresh.name shouldBe att.ref.name
                DmAttachmentFetcher.decryptVerified(fresh, s.blobs.map.getValue(fresh.cid)) shouldBe att.plaintext
                (if (anonymous) s.blobs.unserved else s.blobs.served) shouldBe listOf(fresh.cid)
                s.client.calls.get() shouldBe if (anonymous) 1 else 0
                s.directCalls shouldBe if (anonymous) 0 else 1
            }

            test("a local attachment needs no fetch (anonymous=$anonymous)") {
                val att = Att("local".toByteArray())
                val s = Setup(anonymous)
                s.blobs.map[att.ref.cid] = att.blob
                (s.resolve(att) is ForwardStep.Ok) shouldBe true
                s.client.calls.get() shouldBe 0
                s.directCalls shouldBe 0
            }
        }

        test("tampered bytes, wrong key, wrong size and a truncated blob fail verification, nothing is stored") {
            val att = Att("real".toByteArray())
            val other = Att("other".toByteArray())
            val wrongBytes = Setup(false, direct = { other.blob })
            code(wrongBytes.resolve(att)) shouldBe "attachment-verification-failed"
            wrongBytes.blobs.served shouldBe emptyList<Cid>()

            val wrongKey = DmAttachmentRef(att.ref.cid, "a", "b/c", att.ref.size, other.ref.encryptionKey)
            val lying = Att("sixteen bytes!!!".toByteArray(), declaredSize = 3)
            val truncated = att.blob.copyOf(att.blob.size - 4)
            val truncatedRef = DmAttachmentRef(rawCidOf(truncated), "a", "b/c", att.ref.size, att.ref.encryptionKey)
            for ((ref, blob) in listOf(wrongKey to att.blob, lying.ref to lying.blob, truncatedRef to truncated)) {
                val s = Setup(false)
                s.blobs.map[ref.cid] = blob
                code(s.resolver.resolve(listOf(DmForwardSource(ref, origin)))) shouldBe "attachment-verification-failed"
                s.blobs.served shouldBe emptyList<Cid>()
            }
        }

        test("every fetch outcome over circuits has its own code") {
            val att = Att("x".toByteArray())
            for (
            (result, expected) in
            listOf(
                AttachmentFetchResult.NotFound to "attachments-unavailable",
                AttachmentFetchResult.Unavailable(AttachmentFetchFailure.TIMEOUT) to "attachment-fetch-timeout",
                AttachmentFetchResult.Unavailable(AttachmentFetchFailure.TOO_LARGE) to "attachment-too-large-anonymous",
                AttachmentFetchResult.Unavailable(AttachmentFetchFailure.RATE_LIMITED) to "rate-limited",
                AttachmentFetchResult.Unavailable(AttachmentFetchFailure.NOT_READY) to "anonymity-not-ready",
            )
            ) {
                val s = Setup(true)
                s.client.next = result
                code(s.resolve(att)) shouldBe expected
                s.directCalls shouldBe 0
            }
            code(Setup(true, withFetcher = false).resolve(att)) shouldBe "anonymity-not-ready"
        }

        test("anonymity limit and an own non-local source are refused without any network call") {
            val big = Att("x".toByteArray(), declaredSize = MAX_ANONYMOUS_DM_ATTACHMENT_BYTES + 1L)
            val s = Setup(true)
            code(s.resolve(big)) shouldBe "attachment-too-large-anonymous"
            code(s.resolver.resolve(listOf(DmForwardSource(Att("y".toByteArray()).ref, me)))) shouldBe
                "attachments-unavailable"
            s.client.calls.get() shouldBe 0
            s.directCalls shouldBe 0
        }

        test("a direct fetch that finds nothing is unavailable") {
            code(Setup(false).resolve(Att("x".toByteArray()))) shouldBe "attachments-unavailable"
        }

        test("a hanging direct fetch is interrupted at the deadline") {
            var interrupted = false
            val s =
                Setup(
                    false,
                    core = ForwardFetchCore(deadline = 300.milliseconds),
                    direct = {
                        try {
                            Thread.sleep(30_000)
                        } catch (e: InterruptedException) {
                            interrupted = true
                            throw e
                        }
                        null
                    },
                )
            code(s.resolve(Att("slow".toByteArray()))) shouldBe "attachment-fetch-timeout"
            interrupted shouldBe true
        }

        test("logs and toString never contain a CID, a key, a name or a fingerprint") {
            val att = Att("log check".toByteArray())
            val appender = ListAppender<ILoggingEvent>().also { it.start() }
            val root = LoggerFactory.getLogger(org.slf4j.Logger.ROOT_LOGGER_NAME) as Logger
            val previous = root.level
            root.level = Level.ALL
            root.addAppender(appender)
            try {
                val ok = Setup(true)
                ok.client.next = AttachmentFetchResult.Found(att.blob)
                ok.resolve(att)
                Setup(false, direct = { error("boom ${att.ref.cid}") }).resolve(att)
                Setup(false, direct = { Att("z".toByteArray()).blob }).resolve(att)
            } finally {
                root.detachAppender(appender)
                root.level = previous
            }
            val logged = appender.list.joinToString("\n") { it.formattedMessage }
            logged shouldNotContain att.ref.cid.toString()
            logged shouldNotContain att.ref.encryptionKey.joinToString("") { "%02x".format(it) }
            logged shouldNotContain att.ref.name
            logged shouldNotContain origin.fingerprint()
            DmForwardSource(att.ref, origin).toString() shouldBe "DmForwardSource(REDACTED)"
        }
    })
