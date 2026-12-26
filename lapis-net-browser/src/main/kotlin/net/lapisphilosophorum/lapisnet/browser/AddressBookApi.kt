package net.lapisphilosophorum.lapisnet.browser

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
import io.ktor.server.routing.put
import io.ktor.utils.io.readRemaining
import kotlinx.io.readByteArray
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import net.lapisphilosophorum.lapisnet.browser.addressbook.AddressBookError
import net.lapisphilosophorum.lapisnet.browser.addressbook.AddressBookService
import net.lapisphilosophorum.lapisnet.browser.addressbook.AddressBookValidation
import net.lapisphilosophorum.lapisnet.browser.addressbook.AddressBookView
import net.lapisphilosophorum.lapisnet.browser.addressbook.PutOutcome
import net.lapisphilosophorum.lapisnet.browser.addressbook.RemoveOutcome
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey

@Serializable
data class AddressBookEntryResponse(
    val publicKeyHex: String,
    val fingerprint: String,
    val name: String,
    val note: String,
    val ambiguous: Boolean,
    val ambiguityReason: String?,
)

@Serializable
data class AddressBookPutRequest(
    val name: String,
    val note: String = "",
    val confirmSimilar: Boolean = false,
)

@Serializable
data class AddressBookPutResponse(
    val entry: AddressBookEntryResponse,
    val persisted: Boolean,
)

@Serializable
data class AddressBookStatusResponse(
    val persisted: Boolean,
    val count: Int,
    val max: Int,
    /** `OK` or why the book may look empty or is not saved, see `AddressBookLoadState`. */
    val loadState: String,
)

/** Only fixed codes and fingerprints of stored entries: request text is never echoed. */
@Serializable
data class AddressBookErrorResponse(
    val code: String,
    val similarTo: List<String>? = null,
    val mixedScripts: Boolean? = null,
    /** `key`, `name` or `note`, where the code is about one input. */
    val field: String? = null,
)

private const val CODE_INVALID_BODY = "INVALID_BODY"
private const val CODE_BODY_TOO_LARGE = "BODY_TOO_LARGE"
private const val CODE_UNSUPPORTED_TYPE = "UNSUPPORTED_MEDIA_TYPE"
private const val CODE_SIMILAR_NAME = "SIMILAR_NAME"
private const val CODE_LIMIT_REACHED = "LIMIT_REACHED"
private const val CODE_NOT_SAVED = "NOT_SAVED"
private const val CODE_UNKNOWN_ENTRY = "UNKNOWN_ENTRY"

/** Unknown fields are refused. */
private val strictJson = Json

/**
 * The local address book. Behind the token like every `/api` route (see `installApiAccessGuard`, which also sets
 * `Cache-Control: no-store`). Nothing here touches the network, and no other route ever returns a petname.
 */
internal fun Route.installAddressBookRoutes(
    service: AddressBookService,
    ownKey: Secp256k1PublicKey,
) {
    get("/api/address-book") {
        call.respond(service.list().map { it.toResponse() })
    }

    get("/api/address-book/status") {
        val status = service.status()
        call.respond(
            AddressBookStatusResponse(status.persisted, status.count, status.max, status.loadState.name),
        )
    }

    put("/api/address-book/{publicKeyHex}") {
        val key =
            parseHexPublicKeyOrNull(call.parameters["publicKeyHex"].orEmpty())
                ?: return@put call.refuse(HttpStatusCode.BadRequest, AddressBookError.INVALID_KEY.name, "key")
        if (key == ownKey) return@put call.refuse(HttpStatusCode.BadRequest, AddressBookError.OWN_KEY.name, "key")
        val request = call.receiveBounded() ?: return@put
        when (val outcome = service.put(key, request.name, request.note, request.confirmSimilar)) {
            is PutOutcome.Saved ->
                call.respond(AddressBookPutResponse(outcome.view.toResponse(), outcome.persisted))
            is PutOutcome.Similar ->
                call.respond(
                    HttpStatusCode.Conflict,
                    AddressBookErrorResponse(CODE_SIMILAR_NAME, outcome.similarToFingerprints, outcome.mixedScripts),
                )
            is PutOutcome.Rejected -> call.refuse(HttpStatusCode.BadRequest, outcome.code.name, outcome.field)
            PutOutcome.LimitReached -> call.refuse(HttpStatusCode.Conflict, CODE_LIMIT_REACHED)
            PutOutcome.NotSaved -> call.refuse(HttpStatusCode.ServiceUnavailable, CODE_NOT_SAVED)
        }
    }

    delete("/api/address-book/{publicKeyHex}") {
        val key =
            parseHexPublicKeyOrNull(call.parameters["publicKeyHex"].orEmpty())
                ?: return@delete call.refuse(HttpStatusCode.BadRequest, AddressBookError.INVALID_KEY.name, "key")
        when (service.remove(key)) {
            RemoveOutcome.REMOVED -> call.respond(HttpStatusCode.NoContent)
            RemoveOutcome.UNKNOWN -> call.refuse(HttpStatusCode.NotFound, CODE_UNKNOWN_ENTRY)
            RemoveOutcome.NOT_SAVED -> call.refuse(HttpStatusCode.ServiceUnavailable, CODE_NOT_SAVED)
        }
    }
}

/**
 * The request body, with the size checked before anything is parsed (declared length first, then a bounded read for a
 * body without one). `null` if a refusal was already sent.
 */
private suspend fun ApplicationCall.receiveBounded(): AddressBookPutRequest? {
    if (!request.contentType().match(ContentType.Application.Json)) {
        refuse(HttpStatusCode.UnsupportedMediaType, CODE_UNSUPPORTED_TYPE)
        return null
    }
    val limit = AddressBookValidation.MAX_BODY_BYTES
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
        strictJson.decodeFromString<AddressBookPutRequest>(bytes.decodeToString(throwOnInvalidSequence = true))
    } catch (_: SerializationException) {
        refuse(HttpStatusCode.BadRequest, CODE_INVALID_BODY)
        null
    } catch (_: CharacterCodingException) {
        refuse(HttpStatusCode.BadRequest, CODE_INVALID_BODY)
        null
    }
}

private suspend fun ApplicationCall.refuse(
    status: HttpStatusCode,
    code: String,
    field: String? = null,
) = respond(status, AddressBookErrorResponse(code, field = field))

private fun AddressBookView.toResponse() =
    AddressBookEntryResponse(publicKeyHex, fingerprint, name, note, ambiguous, ambiguityReason)
