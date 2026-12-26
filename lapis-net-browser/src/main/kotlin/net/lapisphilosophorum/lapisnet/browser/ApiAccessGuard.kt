package net.lapisphilosophorum.lapisnet.browser

import io.ktor.http.ContentDisposition
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpMethod
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.Application
import io.ktor.server.application.ApplicationCall
import io.ktor.server.application.ApplicationCallPipeline
import io.ktor.server.application.call
import io.ktor.server.request.header
import io.ktor.server.request.httpMethod
import io.ktor.server.request.path
import io.ktor.server.response.header
import io.ktor.server.response.respond
import io.ktor.server.response.respondBytes
import java.security.MessageDigest

/**
 * Local-API hardening - the request header that carries the per-start [CallSessionToken] on every `/api` call.
 *
 * A header, deliberately not a cookie: a cookie with `Path=/api` would be sent by the browser to EVERY server on
 * 127.0.0.1 (cookies are not scoped by port), whereas a header is never attached automatically (no CSRF, no port
 * leak), and a foreign origin that sets it triggers a CORS preflight that this server (no CORS plugin) never answers.
 */
internal const val API_TOKEN_HEADER = "X-Lapis-Token"

/**
 * Exact RAW request paths served without a token (GET/HEAD only): the static UI shell, which carries no data. Must equal
 * the files in `resources/static` plus `/` (pinned by a test). Everything else - every `/api/...` path, any unknown path,
 * any percent-encoded or double-slash spelling - needs the token (default deny).
 */
internal val PUBLIC_STATIC_PATHS: Set<String> =
    setOf(
        "/",
        "/index.html",
        "/mail.html",
        "/dm.html",
        "/call.html",
        "/address-book.html",
        "/block-list.html",
        "/style.css",
        "/app.js",
        "/mail.js",
        "/dm.js",
        "/call.js",
        "/auth.js",
        "/addressbook.js",
        "/address-book-page.js",
        "/block-list-page.js",
        "/logo.svg",
        "/favicon.svg",
        "/favicon-dunkel.svg",
        "/favicon.ico",
        "/favicon-16.png",
        "/favicon-32.png",
        "/apple-touch-icon.png",
    )

/** CSP of every response: same-origin scripts and styles only, no framing, no plugins, no form posts. */
internal const val CONTENT_SECURITY_POLICY =
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' blob:; connect-src 'self'; " +
        "base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'"

/** CSP of an attachment download: fully sandboxed, nothing may load or run even if it were rendered. */
internal const val ATTACHMENT_CSP = "sandbox; default-src 'none'"

/**
 * Constant-time check of a candidate hex string against [expected]: the hex is decoded (any length mismatch, odd
 * length or non-hex digit gives `false`) and compared with [MessageDigest.isEqual]. Upper- and lower-case digits are
 * both accepted (the decoded bytes are compared, not the text).
 */
internal fun constantTimeTokenEquals(
    expected: ByteArray,
    candidateHex: String?,
): Boolean {
    if (candidateHex == null || candidateHex.length != expected.size * 2) return false
    val decoded = ByteArray(expected.size)
    var valid = true
    for (i in decoded.indices) {
        val hi = Character.digit(candidateHex[i * 2], 16)
        val lo = Character.digit(candidateHex[i * 2 + 1], 16)
        if (hi < 0 || lo < 0) {
            valid = false
        } else {
            decoded[i] = ((hi shl 4) or lo).toByte()
        }
    }
    return MessageDigest.isEqual(expected, decoded) && valid
}

/** Security headers on EVERY response, including 401/403/404/421. Register BEFORE the host check. */
internal fun Application.installSecurityHeaders() {
    intercept(ApplicationCallPipeline.Plugins) {
        call.response.header("X-Content-Type-Options", "nosniff")
        // Call routes and the call page never reveal a Referer. Everything else sends one to this origin only (never
        // cross-origin): the fix-wave-F7 fallback of requireLoopbackRequest needs an own Referer on GET downloads
        // from browsers without Sec-Fetch-Site.
        val path = call.request.path()
        val callScoped = path == "/call.html" || path == "/api/call" || path.startsWith("/api/call/")
        call.response.header("Referrer-Policy", if (callScoped) "no-referrer" else "same-origin")
        call.response.header("X-Frame-Options", "DENY")
        call.response.header("Content-Security-Policy", CONTENT_SECURITY_POLICY)
    }
}

/**
 * Local-API hardening - the gate in front of the whole local `/api`: the static UI shell ([PUBLIC_STATIC_PATHS], GET/HEAD)
 * is public, everything else needs the per-start [token] in [API_TOKEN_HEADER] (`401` otherwise - never a hint whether
 * the token was missing or wrong, never a body-dependent decision, no `WWW-Authenticate`). The only other credential is
 * the call API's own `lapis_call` cookie, honoured solely under `/api/call/<scope>/` because `EventSource` cannot send a
 * header. A state-changing method additionally passes [requireLoopbackRequest] (`Sec-Fetch-Site`/`Origin` when sent).
 *
 * Paths are compared RAW (`request.path()` is not percent-decoded, routing is): `/%61pi/...`, `//api/...` and every
 * other alternative spelling are simply not in the allow-list and so need the token.
 */
internal fun Application.installApiAccessGuard(token: CallSessionToken) {
    intercept(ApplicationCallPipeline.Plugins) {
        val method = call.request.httpMethod
        val safe = method == HttpMethod.Get || method == HttpMethod.Head
        val rawPath = call.request.path()
        if (safe && rawPath in PUBLIC_STATIC_PATHS) return@intercept
        call.response.header(HttpHeaders.CacheControl, "no-store")
        val byHeader = token.matches(call.request.header(API_TOKEN_HEADER))
        val byCallCookie =
            !byHeader &&
                rawPath.startsWith("$CALL_BASE_PATH/${token.scope}/") &&
                token.matches(call.request.cookies[CALL_COOKIE_NAME])
        if (!byHeader && !byCallCookie) {
            call.respond(HttpStatusCode.Unauthorized, ErrorResponse("api token required"))
            finish()
            return@intercept
        }
        if (!safe && !call.requireLoopbackRequest()) finish()
    }
}

/**
 * Strips control characters and caps the length of a download file name taken from a sender. CR, LF and TAB are kept
 * on purpose: Ktor's `Content-Disposition` quoting already rewrites them to the two-character escapes `\r`, `\n`, `\t`
 * (pinned by `BrowserApiMailRoutingTest`), so they can not split the header; every OTHER control character is removed.
 */
internal fun sanitizeAttachmentFileName(name: String): String {
    val cleaned =
        name
            .filter {
                !it.isISOControl() || it == '\r' || it == '\n' || it == '\t'
            }.take(MAX_ATTACHMENT_FILE_NAME_CHARS)
    return cleaned.ifBlank { "attachment" }
}

private const val MAX_ATTACHMENT_FILE_NAME_CHARS = 255

/**
 * Sends [bytes] as a download named [name]. The sender-chosen MIME type is NEVER echoed: a hostile `text/html` or
 * `image/svg+xml` attachment would otherwise be rendered same-origin with the whole local API. Always
 * `application/octet-stream` + `Content-Disposition: attachment` + a sandbox CSP (enforced in addition to the page CSP).
 */
internal suspend fun ApplicationCall.respondAttachmentBytes(
    name: String,
    bytes: ByteArray,
) {
    response.header(
        HttpHeaders.ContentDisposition,
        ContentDisposition.Attachment
            .withParameter(ContentDisposition.Parameters.FileName, sanitizeAttachmentFileName(name))
            .toString(),
    )
    // A second CSP header next to the page CSP: every policy is enforced, so the stricter sandbox always wins.
    response.header("Content-Security-Policy", ATTACHMENT_CSP)
    respondBytes(bytes, ContentType.Application.OctetStream)
}
