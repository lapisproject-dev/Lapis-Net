package net.lapisphilosophorum.lapisnet.browser

import java.security.MessageDigest
import java.security.SecureRandom

/**
 * The per-process secret that authorizes the WHOLE local `/api` (originally V0.8.7b: the call remote control only;
 * local-API hardening extended it to every route, see [installApiAccessGuard]).
 *
 * 32 random bytes, generated once per [BrowserServer] start, handed to the user only through the
 * start URL's fragment (`/call.html#t=<hex>`; a fragment is never sent to a server, never logged by
 * one and never leaks through `Referer`). `call.js` exchanges it for an HttpOnly cookie via
 * `POST /api/call/session`. The token is deliberately excluded from [toString] so it cannot reach
 * a log line or exception message by accident.
 */
class CallSessionToken private constructor(
    private val bytes: ByteArray,
) {
    /** Hex form - ONLY for building the start URL; never log it. */
    val hex: String get() = bytes.toHexString()

    /**
     * Secret URL path segment of every `/api/call` route except `POST /session` (V0.8.7b hardening).
     * Browsers scope cookies by host and path but NOT by port, so the `lapis_call` cookie would also be
     * sent to any other HTTP server on 127.0.0.1. The cookie `Path` is therefore
     * `/api/call/<scope>`: a foreign server cannot make the browser attach the cookie to a URL it can
     * name, because it does not know [scope]. Derived (SHA-256 over a domain label and the token), so it
     * is as unguessable as the token; handed to the page only in the `POST /session` response body.
     */
    val scope: String
        get() {
            val digest = MessageDigest.getInstance("SHA-256")
            digest.update("lapis-net-call-scope".toByteArray(Charsets.UTF_8))
            digest.update(bytes)
            return digest.digest().copyOf(SCOPE_BYTES).toHexString()
        }

    /**
     * Constant-time comparison against a candidate hex string; malformed input yields `false`. Delegates to
     * [constantTimeTokenEquals] (decode, then `MessageDigest.isEqual`).
     */
    fun matches(candidateHex: String?): Boolean = constantTimeTokenEquals(bytes, candidateHex)

    override fun toString(): String = "CallSessionToken(<redacted>)"

    companion object {
        const val SIZE_BYTES = 32
        private const val SCOPE_BYTES = 16

        fun generate(random: SecureRandom = SecureRandom()): CallSessionToken {
            val bytes = ByteArray(SIZE_BYTES)
            random.nextBytes(bytes)
            return CallSessionToken(bytes)
        }
    }
}
