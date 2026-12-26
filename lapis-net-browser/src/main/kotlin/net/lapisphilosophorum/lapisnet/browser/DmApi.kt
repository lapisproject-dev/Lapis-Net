package net.lapisphilosophorum.lapisnet.browser

import io.github.oshai.kotlinlogging.KotlinLogging
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.ApplicationCall
import io.ktor.server.plugins.BadRequestException
import io.ktor.server.plugins.ContentTransformationException
import io.ktor.server.request.receive
import io.ktor.server.response.header
import io.ktor.server.response.respond
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import kotlinx.serialization.Serializable
import net.lapisphilosophorum.lapisnet.directory.PeerDirectoryGossip
import net.lapisphilosophorum.lapisnet.dm.DmAcceptedContacts
import net.lapisphilosophorum.lapisnet.dm.DmAnonymousDeliveryException
import net.lapisphilosophorum.lapisnet.dm.DmAnonymousFailure
import net.lapisphilosophorum.lapisnet.dm.DmAttachmentCipher
import net.lapisphilosophorum.lapisnet.dm.DmAttachmentFetcher
import net.lapisphilosophorum.lapisnet.dm.DmAttachmentRef
import net.lapisphilosophorum.lapisnet.dm.DmContent
import net.lapisphilosophorum.lapisnet.dm.DmContentCodec
import net.lapisphilosophorum.lapisnet.dm.DmDeliveryState
import net.lapisphilosophorum.lapisnet.dm.DmHistoryEntry
import net.lapisphilosophorum.lapisnet.dm.DmHistoryRetentionStatus
import net.lapisphilosophorum.lapisnet.dm.DmRoute
import net.lapisphilosophorum.lapisnet.dm.DmSendOutcome
import net.lapisphilosophorum.lapisnet.dm.DmSessionException
import net.lapisphilosophorum.lapisnet.dm.DmSessionManager
import net.lapisphilosophorum.lapisnet.dm.DmStore
import net.lapisphilosophorum.lapisnet.dm.EncryptedDmAttachmentBlobCodec
import net.lapisphilosophorum.lapisnet.dmonion.attachment.AnonymousAttachmentLimits
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
import net.lapisphilosophorum.lapisnet.storage.NabuStorage
import java.util.Base64
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeoutException

private val logger = KotlinLogging.logger {}

/**
 * V0.8.6b DM browser routes: `GET /api/dm`, `GET /api/dm/{peerHex}`, `POST /api/dm/{peerHex}`,
 * `POST /api/dm/{peerHex}/accept`, `POST /api/dm/{peerHex}/remove`, `POST /api/dm/{peerHex}/forward` (wave Q21-DF), `GET /api/dm/attachment/{peerHex}/{cid}`. Kept in this dedicated
 * file for the exact same readability reason `MailApi.kt` gives for its own routes - see that
 * file's class doc comment, which applies verbatim here.
 *
 * **Wiring, not new capability.** Every byte this file moves already exists in `lapis-net-dm`
 * (`DmSessionManager.sendAuto`, `DmStore`, `DmAcceptedContacts`, `DmAttachmentCipher`,
 * `DmAttachmentFetcher`) - this file is the first caller that reaches any of it from outside a
 * test, exposing it as the `lapis-net-browser` JSON API the hand-written `dm.js` client renders.
 *
 * **CRITICAL SECURITY NOTE, identical in substance to `MailApi.kt`'s own:** [DmMessageResponse.body],
 * attachment names, and every peer-derived display string here are ENTIRELY sender-controlled
 * content that this node never sanitizes or interprets. The hand-written, framework-free `dm.js`
 * client MUST render every one of these fields via `textContent` - see `dm.js`'s own file-header
 * policy.
 *
 * **Explicit, deliberate scope cut for this wave (stated here, not silently omitted, mirroring
 * this module's established practice - see e.g. `MailApi.kt`'s `MAIL_BODY_PREVIEW_CHARS` doc
 * comment): no thread/reply UI.** [DmContent] carries no reply/thread reference at all (unlike
 * mail's `MessageEnvelope.replyTo`/`threadRoot`) - a flat, one-conversation-per-peer view is the
 * whole of the DM data model this wave, so there is nothing to build a thread view over.
 *
 * **History.** `BrowserServer.start` keeps the [DmStore] on disk (encrypted, `dm-history/`), so conversations and
 * sent entries come back after a restart, in anonymity mode too. Accept decisions survive a restart too, separately (encrypted, `dm-accepted-contacts/`).
 *
 * **Acceptance gates (wired since V0.9.15).** `BrowserServer.start` hands ONE `DmAcceptanceCheck` instance to
 * both `MailboxGossip.attach` (offline pre-check, gossip and DHT path) and `DmSessionManager.attach` (post-decrypt
 * classification), built from the operator's `BrowserConfig`. With no gate configured (the default) everybody is
 * accepted as before; with a gate on, a sender who passes none of the gates is quarantined:
 *   - [DmMessageResponse.quarantined] carries the classification of an inbound message while its sender is not an
 *     accepted contact; after "Accept" it is reported as `false` (the stored entry keeps its flag).
 *   - `POST /api/dm/{peerHex}/accept` marks the peer as an accepted contact, which makes the policy accept that peer
 *     regardless of the gates from then on. It is therefore guarded like a state-changing call route (loopback host and
 *     origin, see [requireLoopbackRequest]).
 *   - `POST /api/dm/{peerHex}/remove` takes the peer out of the accepted contacts again (same guards as `/accept`,
 *     idempotent: always 200 with `removed` = whether the peer was a contact). Only that entry goes: the conversation,
 *     mail, ratchet session and replay buffer stay, the identity is not blocked and the peer is not notified. From then
 *     on the gates classify the peer like a stranger again (a no-op without a configured gate). Sending, mailing or
 *     placing a call to the peer makes it a contact again; an automatic re-send never does.
 *   - An outbound send still marks its recipient accepted (see [DmAcceptedContacts]).
 */

@Serializable
data class DmAttachmentSummary(
    val cid: String,
    val name: String,
    val mime: String,
    val size: Long,
)

@Serializable
data class DmMessageResponse(
    val direction: String,
    val body: String,
    val attachments: List<DmAttachmentSummary>,
    val epochSecond: Long,
    /** `true` only for an [DmHistoryEntry.Inbound] entry [net.lapisphilosophorum.lapisnet.dm.DmAcceptancePolicy]
     * quarantined, and only while the peer is not an accepted contact - always `false` for
     * [DmHistoryEntry.Outbound]. */
    val quarantined: Boolean,
    /** `null` for [DmHistoryEntry.Inbound] - mirrors [DmDeliveryState]'s own enum name for
     * `Outbound`. */
    val deliveryState: String?,
    /** V0.10.0-F1: `"direct"` or `"circuit"`; the UI picks its delivery texts by it. */
    val route: String = "direct",
)

@Serializable
data class DmConversationSummary(
    val peerPublicKeyHex: String,
    val peerFingerprint: String,
    val lastMessage: DmMessageResponse,
    val accepted: Boolean,
)

@Serializable
data class NewDmAttachmentRequest(
    val name: String,
    val mime: String,
    /** Base64-encoded raw attachment bytes. */
    val contentBase64: String,
)

@Serializable
data class NewDmRequest(
    val body: String,
    val attachments: List<NewDmAttachmentRequest> = emptyList(),
)

@Serializable
data class NewDmResponse(
    val deliveryState: String,
    /** V0.10.0-F1: `"direct"` or `"circuit"`. */
    val route: String = "direct",
)

/**
 * Wave Q21-DF: `POST /api/dm/{peerHex}/forward`. Only these four fields exist; an unknown field is rejected.
 */
@Serializable
data class DmForwardRequest(
    val body: String,
    val sourcePeerHex: String,
    val sourceEpochSecond: Long,
    val sourceAttachmentCids: List<String> = emptyList(),
)

@Serializable
data class DmForwardResponse(
    val deliveryState: String,
    val route: String,
    val attachments: Int,
)

@Serializable
data class DmContactStatusResponse(
    val peerPublicKeyHex: String,
    val accepted: Boolean,
)

@Serializable
data class DmAcceptResponse(
    val peerPublicKeyHex: String,
    val accepted: Boolean,
)

/**
 * Empty-but-present request body for `POST /api/dm/{peerHex}/accept` - V0.8.6b hardening-pass
 * finding. Every OTHER state-changing POST route in this module and `BrowserApi.kt`/`MailApi.kt`
 * calls `call.receive<...>()` on a real JSON body, which (per `installBrowserApi`'s own "no CORS
 * plugin installed" comment) incidentally requires a `Content-Type: application/json` request - a
 * type that forces the browser to run a CORS preflight before sending the real request, which then
 * fails (no `Access-Control-Allow-Origin` is ever emitted). A route with NO body requirement is
 * exempt from that incidental protection: a plain cross-origin `<form method="POST">` needs no
 * preflight at all and would silently reach this route from any web page the operator's own browser
 * visits while a `BrowserServer` is running locally (loopback-only bind does not help here - the
 * request originates from the victim's own browser, not a remote attacker). Requiring THIS body
 * (accepting any JSON object, even `{}`) closes that gap the same way every sibling route already
 * closes it, without adding a bespoke CSRF-token mechanism this single-user, loopback-only admin
 * API does not otherwise need.
 */
@Serializable
class DmAcceptRequest

@Serializable
data class DmRemoveResponse(
    val peerPublicKeyHex: String,
    val removed: Boolean,
)

/**
 * Empty-but-present request body for `POST /api/dm/{peerHex}/remove`; exists for the same reason as
 * [DmAcceptRequest]: it forces a `Content-Type: application/json` request (CORS preflight, never satisfied by this
 * loopback server) before the state-changing action can run.
 */
@Serializable
class DmRemoveRequest

/** **Deliberately NOT [MAX_MAIL_ATTACHMENT_UPLOAD_BYTES]'s value (25 MiB), unlike an earlier version
 * of this route.** Mail's 25 MiB route cap is STRICTER than mail's own wire-format ceiling
 * (`MessageBodyCodec.MAX_ATTACHMENT_SIZE_BYTES` = 1 GiB), so mail's cap rejects oversized uploads
 * cheaply, before any encryption or storage write. DM's wire-format ceiling is
 * [DmContentCodec.MAX_DM_ATTACHMENT_BYTES] (16 MiB) - reusing mail's 25 MiB value here would be
 * LOOSER than that, letting an oversized upload pass this route-level pre-check, get fully
 * encrypted, and get durably written to Nabu via `storage.put`, only to be rejected afterward by
 * [DmAttachmentRef]'s own `size in 1..MAX_DM_ATTACHMENT_BYTES` check - after the storage write
 * already happened, leaving an orphaned, never-referenced blob behind (worse: a fresh one on every
 * retry, since each encryption run mints a new key and thus a new CID). This constant is therefore
 * pinned to [DmContentCodec.MAX_DM_ATTACHMENT_BYTES] instead, so the cheap route-level check is
 * always at least as strict as the wire-format ceiling it exists to pre-empt. */
const val MAX_DM_ATTACHMENT_UPLOAD_BYTES = DmContentCodec.MAX_DM_ATTACHMENT_BYTES

/**
 * Everything [installDmRoutes] needs beyond [BrowserApiDependencies]' own `identity`/`storage` -
 * kept as its own bundle, rather than folded directly into [BrowserApiDependencies], so a caller
 * that does not want DM wired at all (e.g. an existing test fixture built before this wave) can
 * simply omit it: [BrowserApiDependencies.dm] defaults to `null`, and [installDmRoutes] is only
 * ever called when it is non-null (see `BrowserApi.kt`'s `installBrowserApi`).
 */
class DmApiDependencies(
    val peerDirectory: PeerDirectoryGossip,
    val dmSessionManager: DmSessionManager,
    val dmStore: DmStore,
    val dmAcceptedContacts: DmAcceptedContacts,
    /** Wave Q21: the anonymity-mode download of attachments that are not local; `null` outside anonymity mode. */
    val anonymousAttachments: AnonymousAttachmentFetcher? = null,
    /** Expiry of the stored history; `null` installs no `/api/dm/history-retention` route. */
    val historyRetention: DmHistoryRetentionEndpoints? = null,
)

/** What the history retention routes call. */
class DmHistoryRetentionEndpoints(
    val status: () -> DmHistoryRetentionStatus,
    val acknowledge: () -> DmHistoryRetentionStatus,
)

/** `null` if the history writer was too busy or is shutting down. */
internal fun acknowledgeUnlessBusy(acknowledge: () -> DmHistoryRetentionStatus): DmHistoryRetentionStatus? =
    try {
        acknowledge()
    } catch (_: TimeoutException) {
        null
    } catch (_: RejectedExecutionException) {
        null
    }

/** `GET /api/dm/history-retention`: numbers, dates and fixed identifiers only. */
@Serializable
data class DmHistoryRetentionResponse(
    val state: String,
    val retentionDays: Int?,
    val nextDeletionMonth: String?,
    val nextDeletionDate: String?,
    val migrationMonth: String?,
    val showNotice: Boolean,
    val pausedSinceUptimeHours: Int?,
    val pauseReason: String?,
    val clockAheadDays: Int?,
    val deferredUntilDate: String?,
)

internal fun DmHistoryRetentionStatus.toResponse() =
    DmHistoryRetentionResponse(
        state.wire,
        retentionDays,
        nextDeletionMonth,
        nextDeletionDate,
        migrationMonth,
        showNotice,
        pausedSinceUptimeHours,
        pauseReason,
        clockAheadDays,
        deferredUntilDate,
    )

/** Wave Q21-DF: how many forwards may be in their network phase at once; more are answered `rate-limited`. */
internal const val MAX_CONCURRENT_DM_FORWARDS = 2

/** Wave Q21: refusal codes of the anonymity-mode attachment routes (fixed, content-free). */
internal const val CODE_ATTACHMENTS_UNAVAILABLE_ANONYMOUS = "attachments-unavailable-anonymous"
internal const val CODE_ATTACHMENT_TOO_LARGE_ANONYMOUS = "attachment-too-large-anonymous"
internal const val CODE_ATTACHMENT_FETCH_TIMEOUT_ANONYMOUS = "attachment-fetch-timeout-anonymous"
internal const val CODE_ANONYMITY_NOT_READY = "anonymity-not-ready"
internal const val CODE_RATE_LIMITED = "rate-limited"

/**
 * Wave Q21: the largest DM attachment (plaintext) that can be sent in anonymity mode - what still fits one attachment
 * fetch over circuits once encrypted: [AnonymousAttachmentLimits.MAX_BLOB_BYTES] minus the blob header and GCM tag
 * (4,193,946 bytes, about 4 MiB; the normal mode keeps 16 MiB).
 */
const val MAX_ANONYMOUS_DM_ATTACHMENT_BYTES: Int =
    AnonymousAttachmentLimits.MAX_BLOB_BYTES - EncryptedDmAttachmentBlobCodec.OVERHEAD_BYTES

/** Maps a failed anonymity-mode download to its status and fixed code; `null` for [AnonymousAttachmentFetcher.Outcome.Bytes]. */
internal fun AnonymousAttachmentFetcher.Outcome.refusal(): Pair<HttpStatusCode, String>? =
    when (this) {
        is AnonymousAttachmentFetcher.Outcome.Bytes -> null
        AnonymousAttachmentFetcher.Outcome.Unavailable ->
            HttpStatusCode.NotFound to
                CODE_ATTACHMENTS_UNAVAILABLE_ANONYMOUS
        AnonymousAttachmentFetcher.Outcome.Timeout ->
            HttpStatusCode.GatewayTimeout to
                CODE_ATTACHMENT_FETCH_TIMEOUT_ANONYMOUS
        AnonymousAttachmentFetcher.Outcome.TooLarge ->
            HttpStatusCode.PayloadTooLarge to
                CODE_ATTACHMENT_TOO_LARGE_ANONYMOUS
        AnonymousAttachmentFetcher.Outcome.Busy -> HttpStatusCode.ServiceUnavailable to CODE_RATE_LIMITED
        AnonymousAttachmentFetcher.Outcome.NotReady -> HttpStatusCode.ServiceUnavailable to CODE_ANONYMITY_NOT_READY
    }

/** [inboundRoute] is the route of this node's own mode: an anonymity-mode node receives over circuits only. */
private fun DmHistoryEntry.toResponse(
    inboundRoute: DmRoute,
    peerAccepted: Boolean,
): DmMessageResponse =
    when (this) {
        is DmHistoryEntry.Inbound ->
            DmMessageResponse(
                direction = "inbound",
                body = content.body,
                attachments = content.attachments.map { it.toSummary() },
                epochSecond = epochSecond,
                // the entry's flag stays after "Accept"; the client must not see it any more
                quarantined = quarantined && !peerAccepted,
                deliveryState = null,
                route = inboundRoute.wire,
            )
        is DmHistoryEntry.Outbound ->
            DmMessageResponse(
                direction = "outbound",
                body = content.body,
                attachments = content.attachments.map { it.toSummary() },
                epochSecond = epochSecond,
                quarantined = false,
                deliveryState = deliveryState.name,
                route = route.wire,
            )
    }

private fun DmAttachmentRef.toSummary(): DmAttachmentSummary =
    DmAttachmentSummary(cid = cid.toString(), name = name, mime = mime, size = size)

@Suppress("LongMethod", "CyclomaticComplexMethod")
internal fun Route.installDmRoutes(
    deps: DmApiDependencies,
    storage: NabuStorage,
    localPublicKey: Secp256k1PublicKey,
) {
    val route = deps.dmSessionManager.routeMode()
    val anonymous = route == DmRoute.CIRCUIT
    // Wave Q21-DF: at most this many forwards use the network at once (normal mode has no fetch semaphore of its own).
    val forwardSlots = Semaphore(MAX_CONCURRENT_DM_FORWARDS)
    // constant path segments win over "{peerHex}" in Ktor's routing
    deps.historyRetention?.let { retention ->
        get("/api/dm/history-retention") {
            if (!call.requireLoopbackRequest()) return@get
            call.response.header(HttpHeaders.CacheControl, "no-store")
            call.respond(retention.status().toResponse())
        }
        post("/api/dm/history-retention/acknowledge") {
            if (!call.requireLoopbackRequest()) return@post
            call.response.header(HttpHeaders.CacheControl, "no-store")
            if (retention.status().state.keysUnusable) {
                call.respond(HttpStatusCode.Conflict, ErrorResponse("history-keys-unusable"))
                return@post
            }
            val acknowledged = acknowledgeUnlessBusy(retention.acknowledge)
            if (acknowledged == null) {
                call.respond(HttpStatusCode.ServiceUnavailable, ErrorResponse("history-busy"))
                return@post
            }
            call.respond(acknowledged.toResponse())
        }
    }
    get("/api/dm") {
        val conversations =
            deps.dmStore.peers().mapNotNull { peer ->
                val last = deps.dmStore.lastEntryFor(peer) ?: return@mapNotNull null
                val accepted = deps.dmAcceptedContacts.isAccepted(peer)
                DmConversationSummary(
                    peerPublicKeyHex = peer.bytes.toHexString(),
                    peerFingerprint = peer.fingerprint(),
                    lastMessage = last.toResponse(route, accepted),
                    accepted = accepted,
                )
            }
        call.respond(conversations)
    }

    // contact state of one peer, also for peers without DM history (which GET /api/dm does not list)
    get("/api/dm/{peerHex}/status") {
        val peer = parseHexPublicKeyOrNull(call.parameters["peerHex"] ?: "")
        if (peer == null) {
            call.respond(HttpStatusCode.BadRequest, ErrorResponse("peerHex must be a valid secp256k1 public key hex"))
            return@get
        }
        call.respond(
            DmContactStatusResponse(
                peerPublicKeyHex = peer.bytes.toHexString(),
                accepted = deps.dmAcceptedContacts.isAccepted(peer),
            ),
        )
    }

    get("/api/dm/{peerHex}") {
        val peer = parseHexPublicKeyOrNull(call.parameters["peerHex"] ?: "")
        if (peer == null) {
            call.respond(HttpStatusCode.BadRequest, ErrorResponse("peerHex must be a valid secp256k1 public key hex"))
            return@get
        }
        val accepted = deps.dmAcceptedContacts.isAccepted(peer)
        call.respond(deps.dmStore.historyFor(peer).map { it.toResponse(route, accepted) })
    }

    post("/api/dm/{peerHex}") {
        val peer = parseHexPublicKeyOrNull(call.parameters["peerHex"] ?: "")
        if (peer == null) {
            call.respond(HttpStatusCode.BadRequest, ErrorResponse("peerHex must be a valid secp256k1 public key hex"))
            return@post
        }
        // Sending also marks the recipient as an accepted contact (lifting the gates for them), so this route needs the
        // same DNS-rebinding / foreign-origin defence as /accept.
        if (!call.requireLoopbackRequest()) return@post
        val request = call.receive<NewDmRequest>()

        val bodyBytes = request.body.toByteArray(Charsets.UTF_8)
        if (bodyBytes.size > DmContentCodec.MAX_DM_BODY_BYTES) {
            call.respond(
                HttpStatusCode.BadRequest,
                ErrorResponse("body must be at most ${DmContentCodec.MAX_DM_BODY_BYTES} UTF-8 bytes"),
            )
            return@post
        }
        if (request.attachments.size > DmContentCodec.MAX_DM_ATTACHMENTS) {
            call.respond(
                HttpStatusCode.BadRequest,
                ErrorResponse("at most ${DmContentCodec.MAX_DM_ATTACHMENTS} attachments allowed"),
            )
            return@post
        }
        for (attachment in request.attachments) {
            val nameBytes = attachment.name.toByteArray(Charsets.UTF_8)
            if (nameBytes.size !in 1..DmContentCodec.MAX_ATTACHMENT_NAME_BYTES) {
                call.respond(
                    HttpStatusCode.BadRequest,
                    ErrorResponse(
                        "attachment name must be 1..${DmContentCodec.MAX_ATTACHMENT_NAME_BYTES} UTF-8 bytes",
                    ),
                )
                return@post
            }
            val mimeBytes = attachment.mime.toByteArray(Charsets.UTF_8)
            if (mimeBytes.size !in 1..DmContentCodec.MAX_ATTACHMENT_MIME_BYTES) {
                call.respond(
                    HttpStatusCode.BadRequest,
                    ErrorResponse(
                        "attachment mime must be 1..${DmContentCodec.MAX_ATTACHMENT_MIME_BYTES} UTF-8 bytes",
                    ),
                )
                return@post
            }
            // Cheap upper bound BEFORE any Base64 decoding - mirrors MailApi.kt's identical
            // pre-check ordering for MAX_MAIL_ATTACHMENT_UPLOAD_BYTES.
            val approxDecodedSize = (attachment.contentBase64.length.toLong() * 3) / 4
            // Wave Q21: in anonymity mode an attachment must fit one fetch over circuits (about 4 MiB); refused before
            // any decoding, storage, cipher or session is touched, and again on the decoded size below.
            if (anonymous && approxDecodedSize > MAX_ANONYMOUS_DM_ATTACHMENT_BYTES) {
                call.respond(HttpStatusCode.PayloadTooLarge, ErrorResponse(CODE_ATTACHMENT_TOO_LARGE_ANONYMOUS))
                return@post
            }
            if (approxDecodedSize > MAX_DM_ATTACHMENT_UPLOAD_BYTES) {
                call.respond(
                    HttpStatusCode.BadRequest,
                    ErrorResponse(
                        "attachment '${attachment.name}' content exceeds the " +
                            "$MAX_DM_ATTACHMENT_UPLOAD_BYTES-byte upload limit",
                    ),
                )
                return@post
            }
        }

        val decodedAttachments =
            request.attachments.map { attachment ->
                val rawBytes =
                    runCatching { Base64.getDecoder().decode(attachment.contentBase64) }.getOrElse {
                        call.respond(
                            HttpStatusCode.BadRequest,
                            ErrorResponse("attachment '${attachment.name}' has malformed base64 content"),
                        )
                        return@post
                    }
                if (rawBytes.isEmpty()) {
                    call.respond(
                        HttpStatusCode.BadRequest,
                        ErrorResponse("attachment '${attachment.name}' content must not be empty"),
                    )
                    return@post
                }
                if (anonymous && rawBytes.size > MAX_ANONYMOUS_DM_ATTACHMENT_BYTES) {
                    call.respond(HttpStatusCode.PayloadTooLarge, ErrorResponse(CODE_ATTACHMENT_TOO_LARGE_ANONYMOUS))
                    return@post
                }
                if (rawBytes.size.toLong() > MAX_DM_ATTACHMENT_UPLOAD_BYTES) {
                    call.respond(
                        HttpStatusCode.BadRequest,
                        ErrorResponse(
                            "attachment '${attachment.name}' content exceeds the " +
                                "$MAX_DM_ATTACHMENT_UPLOAD_BYTES-byte upload limit",
                        ),
                    )
                    return@post
                }
                attachment to rawBytes
            }

        // Total-size check BEFORE any encrypt/storage.put below - mirrors DmContent's own
        // MAX_DM_ATTACHMENT_TOTAL_BYTES require(), but run here so a request whose individual
        // attachments each pass MAX_DM_ATTACHMENT_UPLOAD_BYTES but whose SUM does not never reaches
        // DmAttachmentCipher.encrypt/storage.put in the first place - encrypting and durably writing
        // every attachment to Nabu only to have DmContent's constructor reject the total afterward
        // would leave every one of those blobs orphaned in the blockstore (same failure shape
        // MAX_DM_ATTACHMENT_UPLOAD_BYTES's own doc comment describes for a single oversized
        // attachment, generalized to the sum).
        val totalDecodedBytes = decodedAttachments.sumOf { (_, rawBytes) -> rawBytes.size.toLong() }
        if (totalDecodedBytes > DmContentCodec.MAX_DM_ATTACHMENT_TOTAL_BYTES) {
            call.respond(
                HttpStatusCode.BadRequest,
                ErrorResponse(
                    "total attachment size must be at most " +
                        "${DmContentCodec.MAX_DM_ATTACHMENT_TOTAL_BYTES} bytes",
                ),
            )
            return@post
        }

        // Every DM attachment is always encrypted - DmAttachmentRef.encryptionKey is non-nullable,
        // see that class's own doc comment (no "encrypt: Boolean" toggle, unlike mail's).
        val builtAttachments =
            try {
                decodedAttachments.map { (attachment, rawBytes) ->
                    val encrypted = DmAttachmentCipher.encrypt(rawBytes)
                    val blobBytes = EncryptedDmAttachmentBlobCodec.encode(encrypted.blob)
                    // Wave Q21: in anonymity mode the blob goes to the store that is never served or announced (also
                    // not after a later switch to normal mode); this node's onion service hands it out on request.
                    val cid = if (anonymous) storage.putUnserved(blobBytes) else storage.put(blobBytes)
                    DmAttachmentRef(cid, attachment.name, attachment.mime, rawBytes.size.toLong(), encrypted.key)
                }
            } catch (e: IllegalArgumentException) {
                call.respond(HttpStatusCode.BadRequest, ErrorResponse("invalid attachment: ${e.message}"))
                return@post
            }

        val content =
            try {
                DmContent(request.body, builtAttachments)
            } catch (e: IllegalArgumentException) {
                call.respond(HttpStatusCode.BadRequest, ErrorResponse("invalid DM request: ${e.message}"))
                return@post
            }

        val outcome = call.sendOrRespond { deps.dmSessionManager.sendAuto(peer, content) } ?: return@post

        val deliveryState = outcome.toDeliveryState()
        deps.dmStore.recordOutbound(peer, content, deliveryState, route = route)
        call.respond(NewDmResponse(deliveryState.name, route.wire))
    }

    post("/api/dm/{peerHex}/forward") {
        handleDmForward(call, deps, storage, localPublicKey, route, forwardSlots)
    }

    post("/api/dm/{peerHex}/accept") {
        val peer = parseHexPublicKeyOrNull(call.parameters["peerHex"] ?: "")
        if (peer == null) {
            call.respond(HttpStatusCode.BadRequest, ErrorResponse("peerHex must be a valid secp256k1 public key hex"))
            return@post
        }
        // See DmAcceptRequest's own doc comment - the body itself carries no information, it exists
        // solely to force a Content-Type: application/json request (and thus a CORS preflight this
        // loopback server never satisfies) before this state-changing action can run.
        call.receive<DmAcceptRequest>()
        // V0.9.15: accepting a contact now REALLY lifts the acceptance gates for that peer (the gates are wired),
        // so the request must come from this page and no other.
        if (!call.requireLoopbackRequest()) return@post
        deps.dmAcceptedContacts.accept(peer)
        call.respond(DmAcceptResponse(peerPublicKeyHex = peer.bytes.toHexString(), accepted = true))
    }

    post("/api/dm/{peerHex}/remove") {
        val peer = parseHexPublicKeyOrNull(call.parameters["peerHex"] ?: "")
        if (peer == null) {
            call.respond(HttpStatusCode.BadRequest, ErrorResponse("peerHex must be a valid secp256k1 public key hex"))
            return@post
        }
        // Same order as /accept: JSON body first (415/400), then the loopback host/origin guard.
        call.receive<DmRemoveRequest>()
        if (!call.requireLoopbackRequest()) return@post
        val removed = deps.dmAcceptedContacts.remove(peer)
        logger.debug { "dm contact remove: removed=$removed" }
        call.respond(DmRemoveResponse(peerPublicKeyHex = peer.bytes.toHexString(), removed = removed))
    }

    // O(known-history) linear scan across both directions of the given peer's conversation,
    // mirroring MailApi.kt's `/api/mail/attachment/{cid}` route's identical "acceptable at this
    // codebase's established personal-node-scale tolerance" reasoning.
    get("/api/dm/attachment/{peerHex}/{cid}") {
        // Security fix (Q21): in anonymity mode this GET can fetch from the sender's onion service, at a moment the
        // requester chooses. A cross-site subresource must not trigger that (deanonymization oracle: the attacker's
        // onion service sees the fetch). Same-origin fetch and user navigation (Sec-Fetch-Site: none) still pass.
        if (!call.requireLoopbackRequest()) return@get
        val peer = parseHexPublicKeyOrNull(call.parameters["peerHex"] ?: "")
        if (peer == null) {
            call.respond(HttpStatusCode.BadRequest, ErrorResponse("peerHex must be a valid secp256k1 public key hex"))
            return@get
        }
        val target = parseCidOrNull(call.parameters["cid"] ?: "")
        if (target == null) {
            call.respond(HttpStatusCode.BadRequest, ErrorResponse("cid is not a valid CID"))
            return@get
        }

        var foundRef: DmAttachmentRef? = null
        var foundSender: Secp256k1PublicKey? = null
        for (entry in deps.dmStore.historyFor(peer)) {
            val ref = entry.content.attachments.find { it.cid == target } ?: continue
            foundRef = ref
            // An Inbound entry's blob was fetched/dialed from the PEER; an Outbound entry's blob
            // was `storage.put` by this node itself and is always already local - either way,
            // DmAttachmentFetcher.fetchAndDecrypt tries the local blockstore first (see its own doc
            // comment), so passing the wrong "sender" for an Outbound entry never matters in
            // practice, but `peer` is the only externally-dialable identity a browser client can
            // supply here, so it is used uniformly for both directions.
            foundSender = if (entry is DmHistoryEntry.Inbound) entry.peer else localPublicKey
            break
        }
        if (foundRef == null || foundSender == null) {
            call.respond(HttpStatusCode.NotFound, ErrorResponse("attachment not found in this conversation"))
            return@get
        }

        // Anonymity mode (wave Q21): never a direct connection to the sender's node. A blob that is not local is
        // fetched from the sender's onion service (AnonymousAttachmentFetcher); the bytes are then only decrypted and
        // checked here (decryptVerified), never handed to the dialling DmAttachmentFetcher.fetchAndDecrypt.
        if (anonymous) {
            val ref = foundRef
            val blobBytes =
                anonymousDmBlob(deps, storage, ref, foundSender, localPublicKey) ?: run {
                    call.respond(HttpStatusCode.ServiceUnavailable, ErrorResponse(CODE_ANONYMITY_NOT_READY))
                    return@get
                }
            val refusal = blobBytes.refusal()
            if (refusal != null) {
                call.respond(refusal.first, ErrorResponse(refusal.second))
                return@get
            }
            val bytes = (blobBytes as AnonymousAttachmentFetcher.Outcome.Bytes).bytes
            val opened = DmAttachmentFetcher.decryptVerified(ref, bytes)
            if (opened == null) {
                call.respond(HttpStatusCode.NotFound, ErrorResponse(CODE_ATTACHMENTS_UNAVAILABLE_ANONYMOUS))
                return@get
            }
            call.respondAttachmentBytes(ref.name, opened)
            return@get
        }
        val plaintext =
            DmAttachmentFetcher.fetchAndDecrypt(foundRef, foundSender, deps.peerDirectory, storage)
        if (plaintext == null) {
            call.respond(
                HttpStatusCode.NotFound,
                ErrorResponse("attachment blob is not available (unreachable sender, or decryption failed)"),
            )
            return@get
        }

        call.respondAttachmentBytes(foundRef.name, plaintext)
    }
}

private fun DmSendOutcome.toDeliveryState(): DmDeliveryState =
    when (this) {
        DmSendOutcome.SENT_ONLINE -> DmDeliveryState.SENT
        DmSendOutcome.QUEUED_FOR_PICKUP -> DmDeliveryState.QUEUED_FOR_PICKUP
    }

private fun DmAnonymousFailure.status(): HttpStatusCode =
    if (this == DmAnonymousFailure.MESSAGE_TOO_LARGE) {
        HttpStatusCode.PayloadTooLarge
    } else {
        HttpStatusCode.ServiceUnavailable
    }

/**
 * Runs [send] and answers a failure with its fixed code (shared by the send and the forward route); `null` means the
 * call has been answered. [codeOf] names the code of an anonymity-mode refusal.
 */
private suspend fun ApplicationCall.sendOrRespond(
    codeOf: (DmAnonymousFailure) -> String = { it.code },
    send: () -> DmSendOutcome,
): DmSendOutcome? =
    try {
        send()
    } catch (e: DmAnonymousDeliveryException) {
        // Fixed codes only; never a cause chain, an address, a peer id or a fingerprint.
        logger.debug { "anonymous DM send refused: ${e.failure.code}" }
        respond(e.failure.status(), ErrorResponse(codeOf(e.failure)))
        null
    } catch (e: DmSessionException) {
        // The message (which names peers) is never passed on to the client or logged.
        logger.debug { "DM send failed (${e.javaClass.simpleName})" }
        respond(HttpStatusCode.BadGateway, ErrorResponse("dm-send-failed"))
        null
    }

private suspend fun ApplicationCall.refuseForward(
    status: HttpStatusCode,
    code: String,
) {
    logger.debug { "DM forward refused: $code" }
    respond(status, ErrorResponse(code))
}

/**
 * Wave Q21-DF: `POST /api/dm/{peerHex}/forward` - forwards a RECEIVED message to `peerHex`. The client names only the
 * source conversation, the source time and a subset of the source's attachment CIDs; name, MIME type, size, key and
 * original sender come from the DM store. Order: resolve, quarantine, sizes, preflight (circuit lookups only), fetch,
 * verify, re-seal, ONE send. Nothing is sent unless every attachment succeeded.
 */
private suspend fun handleDmForward(
    call: ApplicationCall,
    deps: DmApiDependencies,
    storage: NabuStorage,
    localPublicKey: Secp256k1PublicKey,
    route: DmRoute,
    forwardSlots: Semaphore,
) {
    val anonymous = route == DmRoute.CIRCUIT
    val target = parseHexPublicKeyOrNull(call.parameters["peerHex"] ?: "")
    if (target == null) {
        call.respond(HttpStatusCode.BadRequest, ErrorResponse("peerHex must be a valid secp256k1 public key hex"))
        return
    }
    // before anything: this route makes the node fetch from the original sender at a time the requester chooses
    if (!call.requireLoopbackRequest()) return
    // answered here: the generic handler would log the parse error, which quotes the request
    val request =
        try {
            call.receive<DmForwardRequest>()
        } catch (e: BadRequestException) {
            call.respond(HttpStatusCode.BadRequest, ErrorResponse("invalid forward request"))
            return
        } catch (e: ContentTransformationException) {
            call.respond(HttpStatusCode.BadRequest, ErrorResponse("invalid forward request"))
            return
        }

    if (request.body.toByteArray(Charsets.UTF_8).size > DmContentCodec.MAX_DM_BODY_BYTES) {
        call.respond(
            HttpStatusCode.BadRequest,
            ErrorResponse("body must be at most ${DmContentCodec.MAX_DM_BODY_BYTES} UTF-8 bytes"),
        )
        return
    }
    if (request.sourceAttachmentCids.size > DmContentCodec.MAX_DM_ATTACHMENTS) {
        call.refuseForward(HttpStatusCode.PayloadTooLarge, CODE_FORWARD_TOO_MANY_ATTACHMENTS)
        return
    }
    val sourcePeer = parseHexPublicKeyOrNull(request.sourcePeerHex)
    val parsedCids = request.sourceAttachmentCids.map { parseCidOrNull(it) }
    val wanted = parsedCids.filterNotNull()
    if (sourcePeer == null || wanted.size != parsedCids.size) {
        call.refuseForward(HttpStatusCode.NotFound, CODE_FORWARD_SOURCE_NOT_FOUND)
        return
    }
    if (wanted.toSet().size != wanted.size) {
        call.respond(HttpStatusCode.BadRequest, ErrorResponse("duplicate attachment CIDs"))
        return
    }

    // exactly one received message may match; zero and several look the same
    val entry =
        deps.dmStore
            .historyFor(sourcePeer)
            .filterIsInstance<DmHistoryEntry.Inbound>()
            .filter { candidate ->
                candidate.epochSecond == request.sourceEpochSecond &&
                    candidate.content.attachments
                        .map { it.cid }
                        .containsAll(wanted)
            }.singleOrNull()
    if (entry == null) {
        call.refuseForward(HttpStatusCode.NotFound, CODE_FORWARD_SOURCE_NOT_FOUND)
        return
    }
    // the entry's flag stays after "Accept", so an accepted contact lifts it
    if (entry.quarantined && !deps.dmAcceptedContacts.isAccepted(sourcePeer)) {
        call.refuseForward(HttpStatusCode.Conflict, CODE_FORWARD_SOURCE_QUARANTINED)
        return
    }
    val sourceRefs = wanted.map { cid -> entry.content.attachments.first { it.cid == cid } }
    if (anonymous) {
        if (sourceRefs.any { it.size > MAX_ANONYMOUS_DM_ATTACHMENT_BYTES }) {
            call.refuseForward(HttpStatusCode.PayloadTooLarge, CODE_ATTACHMENT_TOO_LARGE_ANONYMOUS)
            return
        }
    } else if (sourceRefs.any { it.size > DmContentCodec.MAX_DM_ATTACHMENT_BYTES } ||
        sourceRefs.sumOf { it.size } > DmContentCodec.MAX_DM_ATTACHMENT_TOTAL_BYTES
    ) {
        call.refuseForward(HttpStatusCode.PayloadTooLarge, CODE_FORWARD_ATTACHMENTS_TOO_LARGE)
        return
    }
    // never sent: it has the shape (and so the encoded size) of the content that will be sent
    val provisional =
        try {
            DmContent(request.body, sourceRefs)
        } catch (e: IllegalArgumentException) {
            call.respond(HttpStatusCode.BadRequest, ErrorResponse("invalid forward request"))
            return
        }

    if (!forwardSlots.tryAcquire()) {
        call.refuseForward(HttpStatusCode.ServiceUnavailable, CODE_RATE_LIMITED)
        return
    }
    try {
        try {
            deps.dmSessionManager.preflightAuto(target, provisional)
        } catch (e: DmAnonymousDeliveryException) {
            call.refuseForward(e.failure.status(), e.failure.code)
            return
        }
        val resolver =
            DmForwardResolver(
                anonymous = anonymous,
                localKey = localPublicKey,
                local = { storage.getLocal(it) },
                store = { bytes -> if (anonymous) storage.putUnserved(bytes) else storage.put(bytes) },
                anonymousFetcher = if (anonymous) deps.anonymousAttachments else null,
                directFetch = { ref, sender, timeout ->
                    // never reached in anonymity mode (the resolver takes the circuit path); refuse to dial anyway
                    check(!anonymous) { "no direct fetch in anonymity mode" }
                    DmAttachmentFetcher.fetch(ref.cid, sender, deps.peerDirectory, storage, timeout)
                },
            )
        val refs =
            when (val step = resolver.resolve(sourceRefs.map { DmForwardSource(it, sourcePeer) })) {
                is ForwardStep.Ok -> step.value
                is ForwardStep.Refused -> {
                    call.refuseForward(step.refusal.status, step.refusal.code)
                    return
                }
            }
        val content = DmContent(request.body, refs)
        // after a fetch, "not reachable" must not claim that no attachment was fetched
        val codeOf = { failure: DmAnonymousFailure ->
            if (failure == DmAnonymousFailure.RECIPIENT_NOT_REACHABLE_ANONYMOUSLY && refs.isNotEmpty()) {
                CODE_FORWARD_RECIPIENT_LOST
            } else {
                failure.code
            }
        }
        val outcome =
            call.sendOrRespond(codeOf) { deps.dmSessionManager.sendAuto(target, content) } ?: return
        val deliveryState = outcome.toDeliveryState()
        deps.dmStore.recordOutbound(target, content, deliveryState, route = route)
        logger.debug { "DM forward sent (${refs.size} attachments)" }
        call.respond(DmForwardResponse(deliveryState.name, route.wire, refs.size))
    } finally {
        forwardSlots.release()
    }
}

/**
 * Wave Q21: the encrypted blob of [ref] in anonymity mode - local, or fetched from [sender]'s onion service. An outbound
 * attachment (sender = this node) is only ever local. `null` when no fetcher is wired (not ready).
 */
private suspend fun anonymousDmBlob(
    deps: DmApiDependencies,
    storage: NabuStorage,
    ref: DmAttachmentRef,
    sender: Secp256k1PublicKey,
    localPublicKey: Secp256k1PublicKey,
): AnonymousAttachmentFetcher.Outcome? {
    val fetcher = deps.anonymousAttachments
    if (fetcher == null || sender == localPublicKey) {
        val local = runCatching { storage.getLocal(ref.cid) }.getOrNull()
        return when {
            local != null -> AnonymousAttachmentFetcher.Outcome.Bytes(local)
            sender == localPublicKey -> AnonymousAttachmentFetcher.Outcome.Unavailable
            else -> null
        }
    }
    val maxBytes =
        (ref.size + EncryptedDmAttachmentBlobCodec.OVERHEAD_BYTES)
            .coerceAtMost(
                Int.MAX_VALUE.toLong(),
            ).toInt()
    return fetcher.fetch(sender, ref.cid, ref.encryptionKey, maxBytes)
}
