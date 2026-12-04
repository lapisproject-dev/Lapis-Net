package net.lapisphilosophorum.lapisnet.browser

import io.ktor.http.HttpHeaders
import io.ktor.http.HttpMethod
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.ApplicationCall
import io.ktor.server.request.header
import io.ktor.server.request.httpMethod
import io.ktor.server.response.respond
import java.net.URI

private val LOOPBACK_NAMES = listOf("127.0.0.1", "localhost", "[::1]")

/** Fix wave F7: the fixed refusal of a GET/HEAD whose origin can not be told at all. */
internal const val UNVERIFIABLE_ORIGIN_ERROR =
    "request origin unverifiable: use a browser that sends Sec-Fetch-Site (e.g. Safari 16.4 or newer); " +
        "scripts must send Sec-Fetch-Site: none"

/** `authority` (`host:port`) is a loopback name with [port]; the port may be omitted only when it is 80. */
private fun isLoopbackAuthority(
    authority: String,
    port: Int,
): Boolean = LOOPBACK_NAMES.any { authority == "$it:$port" || (port == 80 && authority == it) }

/** A `Referer` of a page of THIS server: `http`, a loopback authority with the bound port, no userinfo or fragment. */
private fun isOwnReferer(
    referer: String,
    port: Int,
): Boolean {
    val uri = runCatching { URI(referer) }.getOrNull() ?: return false
    val authority = uri.rawAuthority ?: return false
    return uri.scheme?.lowercase() == "http" &&
        uri.rawFragment == null &&
        isLoopbackAuthority(authority.lowercase(), port)
}

/**
 * V0.9.15 - the minimal request guard for routes that do not live under the call API's own guard but must not be
 * reachable through DNS rebinding or a cross-site request: `Host` must be a loopback name with the port this server is
 * actually bound to (when sent), `Sec-Fetch-Site` (if sent) must be same-origin/none, and `Origin` (if sent) must be a loopback
 * origin with that port. Responds and returns `false` when the request is refused.
 *
 * **GET and HEAD without both headers (fix wave F7).** Safari before 16.4 and old Firefox send no `Sec-Fetch-Site`,
 * and a cross-site `<img>` or navigation sends no `Origin`. Such a request is accepted only with a `Referer` of this
 * server itself (same loopback names and bound port); otherwise 403 ([UNVERIFIABLE_ORIGIN_ERROR]). A page can not set
 * `Referer` or `Sec-*`: a foreign page sends its own or none. A non-browser client sends `Sec-Fetch-Site: none`.
 *
 * Browsers always send `Origin` on a cross-origin POST and on any `fetch` POST, so a page the operator visits cannot
 * reach a state-changing route unnoticed; a missing `Origin` can only come from a non-browser client on this machine.
 */
internal suspend fun ApplicationCall.requireLoopbackRequest(): Boolean {
    if (!requireLoopbackHost()) return false
    val port = request.local.localPort
    val fetchSite = request.header("Sec-Fetch-Site")
    if (fetchSite != null && fetchSite != "same-origin" && fetchSite != "none") {
        respond(HttpStatusCode.Forbidden, ErrorResponse("cross-site request refused"))
        return false
    }
    val origin = request.header(HttpHeaders.Origin)?.lowercase()
    if (origin != null &&
        !(origin.startsWith("http://") && isLoopbackAuthority(origin.removePrefix("http://"), port))
    ) {
        respond(HttpStatusCode.Forbidden, ErrorResponse("origin not allowed"))
        return false
    }
    val safeMethod = request.httpMethod == HttpMethod.Get || request.httpMethod == HttpMethod.Head
    if (safeMethod && fetchSite == null && origin == null) {
        val referer = request.header(HttpHeaders.Referrer)
        if (referer == null || !isOwnReferer(referer, port)) {
            respond(HttpStatusCode.Forbidden, ErrorResponse(UNVERIFIABLE_ORIGIN_ERROR))
            return false
        }
    }
    return true
}

/**
 * Host-only part of [requireLoopbackRequest], safe for read routes too: a DNS-rebinding page is same-origin from the
 * browser's view (so CORS and Origin/Sec-Fetch-Site do not stop it) but always carries its own attacker-controlled
 * `Host`. Installed globally for every `/api/` route in [installBrowserApi]. Responds 421 and returns `false` on mismatch.
 */
internal suspend fun ApplicationCall.requireLoopbackHost(): Boolean {
    val port = request.local.localPort
    val host = request.header(HttpHeaders.Host)?.lowercase()
    // A browser (and so a DNS-rebinding page) always sends Host; only a non-browser client on this machine can omit it.
    // A Host header omits the port when it is the HTTP default (80).
    if (host != null && !isLoopbackAuthority(host, port)) {
        respond(HttpStatusCode(421, "Misdirected Request"), ErrorResponse("unexpected host"))
        return false
    }
    return true
}
