package net.lapisphilosophorum.lapisnet.browser

import io.github.oshai.kotlinlogging.KotlinLogging
import io.ipfs.cid.Cid
import io.ktor.http.HttpStatusCode
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runInterruptible
import net.lapisphilosophorum.lapisnet.dm.DmAttachmentCipher
import net.lapisphilosophorum.lapisnet.dm.DmAttachmentFetcher
import net.lapisphilosophorum.lapisnet.dm.DmAttachmentRef
import net.lapisphilosophorum.lapisnet.dm.EncryptedDmAttachmentBlobCodec
import net.lapisphilosophorum.lapisnet.dmonion.attachment.AnonymousAttachmentLimits
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
import kotlin.coroutines.cancellation.CancellationException
import kotlin.time.Duration
import kotlin.time.toJavaDuration

private val logger = KotlinLogging.logger {}

/** Wave Q21-DF: the fixed codes of the DM forward route (content-free). */
internal const val CODE_FORWARD_SOURCE_NOT_FOUND = "forward-source-not-found"
internal const val CODE_FORWARD_SOURCE_QUARANTINED = "forward-source-quarantined"
internal const val CODE_FORWARD_TOO_MANY_ATTACHMENTS = "too-many-attachments"
internal const val CODE_FORWARD_ATTACHMENTS_TOO_LARGE = "attachments-too-large"
internal const val CODE_FORWARD_ATTACHMENTS_UNAVAILABLE = "attachments-unavailable"
internal const val CODE_FORWARD_FETCH_TIMEOUT = "attachment-fetch-timeout"
internal const val CODE_FORWARD_VERIFICATION_FAILED = "attachment-verification-failed"
internal const val CODE_FORWARD_RECIPIENT_LOST = "forward-recipient-lost"

/** One attachment of a forwarded DM, resolved ONLY server side from the DM store. */
internal class DmForwardSource(
    val ref: DmAttachmentRef,
    val originalSender: Secp256k1PublicKey,
) {
    override fun toString(): String = "DmForwardSource(REDACTED)"
}

/**
 * Wave Q21-DF: makes every attachment of a forwarded DM local, checks it, and seals it again under a FRESH key and CID.
 * The original key and CID never leave this node. In anonymity mode a blob that is not local comes only from the
 * original sender's onion service ([anonymousFetcher]) and the new blob is stored unserved ([store]); in normal mode it
 * comes from [directFetch]. Nothing logged names a CID, a key, a peer or an attachment name.
 */
internal class DmForwardResolver(
    private val anonymous: Boolean,
    private val localKey: Secp256k1PublicKey,
    private val local: (Cid) -> ByteArray?,
    private val store: (ByteArray) -> Cid,
    private val anonymousFetcher: AnonymousAttachmentFetcher?,
    private val directFetch: (DmAttachmentRef, Secp256k1PublicKey, java.time.Duration) -> ByteArray?,
    private val io: CoroutineDispatcher = Dispatchers.IO,
    private val core: ForwardFetchCore = ForwardFetchCore(),
) {
    suspend fun resolve(sources: List<DmForwardSource>): ForwardStep<List<DmAttachmentRef>> =
        core.run(sources, DmForwardAdapter(), CODES)

    private inner class DmForwardAdapter : ForwardSourceAdapter<DmForwardSource, DmAttachmentRef> {
        override fun precheck(source: DmForwardSource): ForwardRefusal? {
            if (anonymous && source.ref.size > MAX_ANONYMOUS_DM_ATTACHMENT_BYTES) {
                return ForwardRefusal(HttpStatusCode.PayloadTooLarge, CODE_ATTACHMENT_TOO_LARGE_ANONYMOUS)
            }
            // never fetch "from this node itself"
            if (source.originalSender == localKey && !isLocal(source)) return unavailable()
            return null
        }

        override fun isLocal(source: DmForwardSource): Boolean =
            runCatching { local(source.ref.cid) }.getOrNull() != null

        override suspend fun obtain(
            source: DmForwardSource,
            remaining: Duration,
        ): ForwardStep<ByteArray> {
            val ref = source.ref
            val bytes =
                runCatching { local(ref.cid) }.getOrNull()
                    ?: when (val fetched = if (anonymous) fetchAnonymous(source) else fetchDirect(source, remaining)) {
                        is ForwardStep.Ok -> fetched.value
                        is ForwardStep.Refused -> return fetched
                    }
            if (EncryptedDmAttachmentBlobCodec.cidFor(bytes) != ref.cid) return verificationFailed()
            return ForwardStep.Ok(bytes)
        }

        private suspend fun fetchAnonymous(source: DmForwardSource): ForwardStep<ByteArray> {
            val fetcher =
                anonymousFetcher
                    ?: return ForwardStep.Refused(
                        ForwardRefusal(HttpStatusCode.ServiceUnavailable, CODE_ANONYMITY_NOT_READY),
                    )
            val ref = source.ref
            val maxBytes =
                (ref.size + EncryptedDmAttachmentBlobCodec.OVERHEAD_BYTES)
                    .coerceIn(1L, AnonymousAttachmentLimits.MAX_BLOB_BYTES.toLong())
                    .toInt()
            val outcome = fetcher.fetch(source.originalSender, ref.cid, ref.encryptionKey, maxBytes)
            val refusal = outcome.forwardRefusal()
            return if (refusal != null) {
                ForwardStep.Refused(refusal)
            } else {
                ForwardStep.Ok((outcome as AnonymousAttachmentFetcher.Outcome.Bytes).bytes)
            }
        }

        private suspend fun fetchDirect(
            source: DmForwardSource,
            remaining: Duration,
        ): ForwardStep<ByteArray> {
            if (!remaining.isPositive()) return ForwardStep.Refused(CODES.timeout)
            val bytes =
                try {
                    runInterruptible(io) {
                        directFetch(source.ref, source.originalSender, remaining.toJavaDuration())
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    logger.debug { "a forwarded attachment could not be fetched (${e.javaClass.simpleName})" }
                    null
                }
            return if (bytes == null) ForwardStep.Refused(unavailable()) else ForwardStep.Ok(bytes)
        }

        override fun reseal(
            source: DmForwardSource,
            blob: ByteArray,
        ): ForwardStep<DmAttachmentRef> {
            val ref = source.ref
            var plaintext: ByteArray? = null
            try {
                plaintext = DmAttachmentFetcher.decryptVerified(ref, blob) ?: return verificationFailed()
                val fresh = DmAttachmentCipher.encrypt(plaintext)
                val cid = store(EncryptedDmAttachmentBlobCodec.encode(fresh.blob))
                return ForwardStep.Ok(DmAttachmentRef(cid, ref.name, ref.mime, plaintext.size.toLong(), fresh.key))
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                logger.debug { "a forwarded attachment could not be re-sealed (${e.javaClass.simpleName})" }
                return verificationFailed()
            } finally {
                plaintext?.fill(0)
            }
        }
    }

    private fun unavailable(): ForwardRefusal =
        ForwardRefusal(HttpStatusCode.Conflict, CODE_FORWARD_ATTACHMENTS_UNAVAILABLE)

    private fun verificationFailed(): ForwardStep.Refused =
        ForwardStep.Refused(ForwardRefusal(HttpStatusCode.Conflict, CODE_FORWARD_VERIFICATION_FAILED))

    private companion object {
        val CODES =
            ForwardRefusalCodes(
                tooManyFetches = ForwardRefusal(HttpStatusCode.PayloadTooLarge, CODE_FORWARD_TOO_MANY_ATTACHMENTS),
                timeout = ForwardRefusal(HttpStatusCode.GatewayTimeout, CODE_FORWARD_FETCH_TIMEOUT),
            )
    }
}

/** The forward's own mapping of a failed anonymity-mode fetch (the download mapping, [refusal], has other codes). */
internal fun AnonymousAttachmentFetcher.Outcome.forwardRefusal(): ForwardRefusal? =
    when (this) {
        is AnonymousAttachmentFetcher.Outcome.Bytes -> null
        AnonymousAttachmentFetcher.Outcome.Unavailable ->
            ForwardRefusal(HttpStatusCode.Conflict, CODE_FORWARD_ATTACHMENTS_UNAVAILABLE)
        AnonymousAttachmentFetcher.Outcome.Timeout ->
            ForwardRefusal(HttpStatusCode.GatewayTimeout, CODE_FORWARD_FETCH_TIMEOUT)
        AnonymousAttachmentFetcher.Outcome.TooLarge ->
            ForwardRefusal(HttpStatusCode.PayloadTooLarge, CODE_ATTACHMENT_TOO_LARGE_ANONYMOUS)
        AnonymousAttachmentFetcher.Outcome.Busy ->
            ForwardRefusal(HttpStatusCode.ServiceUnavailable, CODE_RATE_LIMITED)
        AnonymousAttachmentFetcher.Outcome.NotReady ->
            ForwardRefusal(HttpStatusCode.ServiceUnavailable, CODE_ANONYMITY_NOT_READY)
    }
