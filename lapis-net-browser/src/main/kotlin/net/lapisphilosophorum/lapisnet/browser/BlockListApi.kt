package net.lapisphilosophorum.lapisnet.browser

import io.github.oshai.kotlinlogging.KotlinLogging
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.ApplicationCall
import io.ktor.server.request.contentLength
import io.ktor.server.request.contentType
import io.ktor.server.request.receiveChannel
import io.ktor.server.response.respond
import io.ktor.server.routing.Route
import io.ktor.server.routing.delete
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.put
import io.ktor.utils.io.readRemaining
import kotlinx.io.readByteArray
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import net.lapisphilosophorum.lapisnet.browser.blocklist.BlockListLimits
import net.lapisphilosophorum.lapisnet.browser.blocklist.BlockListService
import net.lapisphilosophorum.lapisnet.browser.blocklist.BlockListView
import net.lapisphilosophorum.lapisnet.browser.blocklist.BlockPutOutcome
import net.lapisphilosophorum.lapisnet.browser.blocklist.BlockRemoveOutcome
import net.lapisphilosophorum.lapisnet.browser.blocklist.BlockState
import net.lapisphilosophorum.lapisnet.browser.blocklist.ResetOutcome
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey

private val logger = KotlinLogging.logger {}

@Serializable
data class BlockListEntryResponse(
    val publicKeyHex: String,
    val fingerprint: String,
    /** `MUTE` or `BLOCK`. */
    val state: String,
    val sinceEpochSecond: Long,
)

@Serializable
data class BlockListRefusedResponse(
    val dm: Long,
    val mail: Long,
    val call: Long,
)

@Serializable
data class BlockListResponse(
    /** `OK` or why the list may look empty or is not saved, see `BlockListLoadState`. */
    val loadState: String,
    val persisted: Boolean,
    val readOnly: Boolean,
    val count: Int,
    val max: Int,
    val refused: BlockListRefusedResponse,
    val entries: List<BlockListEntryResponse>,
)

@Serializable
data class BlockListPutRequest(
    val state: String,
    val restoreSince: Long? = null,
)

@Serializable
data class BlockListPutResponse(
    val entry: BlockListEntryResponse,
    val previous: String?,
    val persisted: Boolean,
)

@Serializable
data class BlockListDeleteResponse(
    val previous: String,
    val persisted: Boolean,
)

/** Only fixed codes: request text is never echoed. */
@Serializable
data class BlockListErrorResponse(
    val code: String,
    val field: String? = null,
)

@Serializable
private class BlockListResetRequest

private const val CODE_INVALID_KEY = "INVALID_KEY"
private const val CODE_OWN_KEY = "OWN_KEY"
private const val CODE_INVALID_BODY = "INVALID_BODY"
private const val CODE_BODY_TOO_LARGE = "BODY_TOO_LARGE"
private const val CODE_UNSUPPORTED_TYPE = "UNSUPPORTED_MEDIA_TYPE"
private const val CODE_LIMIT_REACHED = "LIMIT_REACHED"
private const val CODE_READ_ONLY = "READ_ONLY"
private const val CODE_NOT_DAMAGED = "NOT_DAMAGED"
private const val CODE_NOT_SAVED = "NOT_SAVED"
private const val CODE_UNKNOWN_ENTRY = "UNKNOWN_ENTRY"

/** Unknown fields are refused. */
private val strictJson = Json

/**
 * The local mute and block list. Behind the token like every `/api` route (see `installApiAccessGuard`, which also
 * checks the origin of every change and sets `Cache-Control: no-store`). Nothing here touches the network.
 */
internal fun Route.installBlockListRoutes(
    service: BlockListService,
    ownKey: Secp256k1PublicKey,
) {
    get("/api/block-list") {
        call.respond(service.response())
    }

    put("/api/block-list/{publicKeyHex}") {
        val key =
            parseHexPublicKeyOrNull(call.parameters["publicKeyHex"].orEmpty())
                ?: return@put call.refuse(HttpStatusCode.BadRequest, CODE_INVALID_KEY, "key")
        if (key == ownKey) return@put call.refuse(HttpStatusCode.BadRequest, CODE_OWN_KEY, "key")
        val request = call.receiveStrict<BlockListPutRequest>() ?: return@put
        val state =
            BlockState.entries.firstOrNull { it.name == request.state }
                ?: return@put call.refuse(HttpStatusCode.BadRequest, CODE_INVALID_BODY, "state")
        when (val outcome = service.put(key, state, request.restoreSince)) {
            is BlockPutOutcome.Saved -> {
                logger.debug { "block list put: state=$state persisted=${outcome.persisted}" }
                call.respond(
                    BlockListPutResponse(outcome.view.toResponse(), outcome.previous?.name, outcome.persisted),
                )
            }
            BlockPutOutcome.OwnKey -> call.refuse(HttpStatusCode.BadRequest, CODE_OWN_KEY, "key")
            // 413 here (the address book answers 409): the list as a whole is too large for one more entry
            BlockPutOutcome.LimitReached -> call.refuse(HttpStatusCode.PayloadTooLarge, CODE_LIMIT_REACHED)
            BlockPutOutcome.ReadOnly -> call.refuse(HttpStatusCode.Conflict, CODE_READ_ONLY)
            BlockPutOutcome.NotSaved -> call.refuse(HttpStatusCode.ServiceUnavailable, CODE_NOT_SAVED)
        }
    }

    delete("/api/block-list/{publicKeyHex}") {
        val key =
            parseHexPublicKeyOrNull(call.parameters["publicKeyHex"].orEmpty())
                ?: return@delete call.refuse(HttpStatusCode.BadRequest, CODE_INVALID_KEY, "key")
        when (val outcome = service.remove(key)) {
            is BlockRemoveOutcome.Removed ->
                call.respond(BlockListDeleteResponse(outcome.previous.name, outcome.persisted))
            BlockRemoveOutcome.Unknown -> call.refuse(HttpStatusCode.NotFound, CODE_UNKNOWN_ENTRY)
            BlockRemoveOutcome.ReadOnly -> call.refuse(HttpStatusCode.Conflict, CODE_READ_ONLY)
            BlockRemoveOutcome.NotSaved -> call.refuse(HttpStatusCode.ServiceUnavailable, CODE_NOT_SAVED)
        }
    }

    // the JSON body keeps this out of reach of a plain cross-site form post
    post("/api/block-list/reset") {
        call.receiveStrict<BlockListResetRequest>() ?: return@post
        when (service.reset()) {
            ResetOutcome.RESET -> call.respond(service.response())
            ResetOutcome.NOT_DAMAGED -> call.refuse(HttpStatusCode.Conflict, CODE_NOT_DAMAGED)
            ResetOutcome.NOT_SAVED -> call.refuse(HttpStatusCode.ServiceUnavailable, CODE_NOT_SAVED)
        }
    }
}

private suspend fun BlockListService.response(): BlockListResponse {
    val status = status()
    return BlockListResponse(
        loadState = status.loadState.name,
        persisted = status.persisted,
        readOnly = status.readOnly,
        count = status.count,
        max = status.max,
        refused = BlockListRefusedResponse(status.refused.dm, status.refused.mail, status.refused.call),
        entries = list().map { it.toResponse() },
    )
}

/**
 * The request body, with the size checked before anything is parsed (declared length first, then a bounded read for a
 * body without one). `null` if a refusal was already sent.
 */
private suspend inline fun <reified T : Any> ApplicationCall.receiveStrict(): T? {
    if (!request.contentType().match(ContentType.Application.Json)) {
        refuse(HttpStatusCode.UnsupportedMediaType, CODE_UNSUPPORTED_TYPE)
        return null
    }
    val limit = BlockListLimits.MAX_BODY_BYTES
    val declared = request.contentLength()
    val bytes =
        if (declared != null && declared > limit) {
            null
        } else {
            receiveChannel().readRemaining(limit + 1L).readByteArray().takeIf { it.size <= limit }
        }
    if (bytes == null) {
        refuse(HttpStatusCode.PayloadTooLarge, CODE_BODY_TOO_LARGE)
        return null
    }
    return try {
        strictJson.decodeFromString<T>(bytes.decodeToString(throwOnInvalidSequence = true))
    } catch (_: SerializationException) {
        refuse(HttpStatusCode.BadRequest, CODE_INVALID_BODY)
        null
    } catch (_: CharacterCodingException) {
        refuse(HttpStatusCode.BadRequest, CODE_INVALID_BODY)
        null
    } catch (_: IllegalArgumentException) {
        refuse(HttpStatusCode.BadRequest, CODE_INVALID_BODY)
        null
    }
}

private suspend fun ApplicationCall.refuse(
    status: HttpStatusCode,
    code: String,
    field: String? = null,
) = respond(status, BlockListErrorResponse(code, field))

private fun BlockListView.toResponse() = BlockListEntryResponse(publicKeyHex, fingerprint, state.name, sinceEpochSecond)
