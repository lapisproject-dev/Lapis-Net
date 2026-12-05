package net.lapisphilosophorum.lapisnet.browser

import io.github.oshai.kotlinlogging.KotlinLogging
import io.ipfs.cid.Cid
import io.ktor.http.HttpStatusCode
import net.lapisphilosophorum.lapisnet.dmonion.attachment.AnonymousAttachmentLimits
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
import net.lapisphilosophorum.lapisnet.mail.AttachmentRef
import net.lapisphilosophorum.lapisnet.mail.EncryptedAttachmentBlobCodec
import net.lapisphilosophorum.lapisnet.mail.MailAnonymousFailure
import net.lapisphilosophorum.lapisnet.mail.MailAttachmentCipher
import net.lapisphilosophorum.lapisnet.mail.MessageBodyCodec
import kotlin.coroutines.cancellation.CancellationException
import kotlin.time.Duration

private val logger = KotlinLogging.logger {}

/**
 * Wave Q21-F, unreleased: the attachment a forward names, resolved server side from the inbox or the sent folder. The
 * client only ever names `(messageCid, attachmentCid)`; the key, the name, the MIME type, the size and the original
 * sender come from here, never from the request.
 */
internal class ForwardSource(
    val ref: AttachmentRef,
    val originalSender: Secp256k1PublicKey,
) {
    override fun toString(): String = "ForwardSource(REDACTED)"
}

/**
 * Wave Q21-F: "fetch first, then bundle". Turns the [ForwardSource]s of a forwarded mail into attachment references
 * that are ALL local, before the mail is handed to the sender (so there is never a partial send):
 *  - an attachment that is not local is fetched from the original sender's onion service (only an encrypted one, only
 *    from somebody else, at most [MAX_FORWARD_FETCHES] per forward, all within [deadline]);
 *  - an encrypted attachment is decrypted with its original key and sealed again under a FRESH key and CID, stored
 *    unserved. The forwarder never passes the original key on, the new recipients cannot ask the original sender for the
 *    original CID, and this node's own attachment service later offers only its own new blob (decision Q21-G);
 *  - an unencrypted attachment must already be local and is sealed under a fresh key and CID as well: its original CID may
 *    be announced under this node's PeerId (a blob stored in normal mode), and passing it on would let a recipient link the
 *    anonymous forward to this node through a DHT provider lookup (Q21 invariant).
 * Every failure of a fetch, a decryption or a check ends in one fixed refusal; nothing logged names a CID, a key or a
 * peer. The limits are provisional and not measured.
 */
internal class MailForwardResolver(
    private val local: (Cid) -> ByteArray?,
    private val putUnserved: (ByteArray) -> Cid,
    private val fetcher: AnonymousAttachmentFetcher?,
    private val localKey: Secp256k1PublicKey,
    private val deadline: Duration = FORWARD_FETCH_DEADLINE,
) {
    sealed interface ForwardOutcome {
        class Refs(
            val refs: List<AttachmentRef>,
        ) : ForwardOutcome

        class Refused(
            val status: HttpStatusCode,
            val code: String,
        ) : ForwardOutcome
    }

    private val core = ForwardFetchCore(deadline = deadline)

    private val codes =
        ForwardRefusalCodes(
            tooManyFetches =
                ForwardRefusal(HttpStatusCode.PayloadTooLarge, MailAnonymousFailure.MAIL_TOO_LARGE_ANONYMOUS.wire),
            timeout = ForwardRefusal(HttpStatusCode.GatewayTimeout, CODE_ATTACHMENT_FETCH_TIMEOUT_ANONYMOUS),
        )

    suspend fun resolve(sources: List<ForwardSource>): ForwardOutcome =
        when (val step = core.run(sources, MailForwardAdapter(), codes)) {
            is ForwardStep.Ok -> {
                logger.debug { "forward resolved ${step.value.size} attachments" }
                ForwardOutcome.Refs(step.value)
            }
            is ForwardStep.Refused -> ForwardOutcome.Refused(step.refusal.status, step.refusal.code)
        }

    private inner class MailForwardAdapter : ForwardSourceAdapter<ForwardSource, AttachmentRef> {
        override fun precheck(source: ForwardSource): ForwardRefusal? {
            val ref = source.ref
            if (ref.size + EncryptedAttachmentBlobCodec.OVERHEAD_BYTES > AnonymousAttachmentLimits.MAX_BLOB_BYTES) {
                return ForwardRefusal(HttpStatusCode.PayloadTooLarge, CODE_ATTACHMENT_TOO_LARGE_ANONYMOUS)
            }
            if (isLocal(source)) return null
            if (ref.encryptionKey == null || source.originalSender == localKey) return unavailable()
            return null
        }

        override fun isLocal(source: ForwardSource): Boolean = runCatching { local(source.ref.cid) }.getOrNull() != null

        override suspend fun obtain(
            source: ForwardSource,
            remaining: Duration,
        ): ForwardStep<ByteArray> {
            val ref = source.ref
            runCatching { local(ref.cid) }.getOrNull()?.let { return ForwardStep.Ok(it) }
            val activeFetcher =
                fetcher
                    ?: return ForwardStep.Refused(
                        ForwardRefusal(HttpStatusCode.ServiceUnavailable, CODE_ANONYMITY_NOT_READY),
                    )
            val maxBytes =
                (ref.size + EncryptedAttachmentBlobCodec.OVERHEAD_BYTES)
                    .coerceIn(1L, AnonymousAttachmentLimits.MAX_BLOB_BYTES.toLong())
                    .toInt()
            val outcome = activeFetcher.fetch(source.originalSender, ref.cid, ref.encryptionKey, maxBytes)
            val failure = outcome.refusal()
            if (failure != null) return ForwardStep.Refused(forSend(failure))
            val bytes = (outcome as AnonymousAttachmentFetcher.Outcome.Bytes).bytes
            // defense in depth: the client verified it already, never bundle bytes that do not hash to the CID
            if (MessageBodyCodec.cidFor(bytes) != ref.cid) return ForwardStep.Refused(unavailable())
            return ForwardStep.Ok(bytes)
        }

        override fun reseal(
            source: ForwardSource,
            blob: ByteArray,
        ): ForwardStep<AttachmentRef> {
            val sealed = sealAgain(source.ref, source.ref.encryptionKey, blob)
            return if (sealed == null) ForwardStep.Refused(unavailable()) else ForwardStep.Ok(sealed)
        }
    }

    /** Decrypts with the original key (none for an unencrypted attachment) and seals again under a fresh key; `null` on any failure (one undifferentiated code). */
    private fun sealAgain(
        ref: AttachmentRef,
        key: ByteArray?,
        blobBytes: ByteArray,
    ): AttachmentRef? {
        var plaintext: ByteArray? = null
        try {
            plaintext =
                if (key == null) {
                    blobBytes.copyOf()
                } else {
                    MailAttachmentCipher.decrypt(EncryptedAttachmentBlobCodec.decode(blobBytes), key)
                }
            if (plaintext.size.toLong() > ref.size) return null
            val fresh = MailAttachmentCipher.encrypt(plaintext)
            val cid = putUnserved(EncryptedAttachmentBlobCodec.encode(fresh.blob))
            return AttachmentRef(cid, ref.name, ref.mime, plaintext.size.toLong(), encryptionKey = fresh.key)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            logger.debug { "a forwarded attachment could not be re-sealed (${e.javaClass.simpleName})" }
            return null
        } finally {
            plaintext?.fill(0)
        }
    }

    /** On the send path an unavailable attachment is a conflict (409), as in the sender's own refusal; the rest is as for a download. */
    private fun forSend(failure: Pair<HttpStatusCode, String>): ForwardRefusal =
        if (failure.second == CODE_ATTACHMENTS_UNAVAILABLE_ANONYMOUS) {
            unavailable()
        } else {
            ForwardRefusal(failure.first, failure.second)
        }

    private fun unavailable(): ForwardRefusal =
        ForwardRefusal(HttpStatusCode.Conflict, MailAnonymousFailure.ATTACHMENTS_UNAVAILABLE_ANONYMOUS.wire)

    companion object {
        /** Provisional, not measured: how many attachments of one forward may be fetched through circuits. */
        const val MAX_FORWARD_FETCHES = ForwardFetchCore.MAX_FORWARD_FETCHES

        /** Provisional, not measured: the whole fetch phase of one forward. */
        val FORWARD_FETCH_DEADLINE: Duration = ForwardFetchCore.FORWARD_FETCH_DEADLINE
    }
}
