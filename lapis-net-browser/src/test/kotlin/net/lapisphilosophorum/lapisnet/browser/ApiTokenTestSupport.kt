package net.lapisphilosophorum.lapisnet.browser

import io.ktor.client.HttpClient
import io.ktor.client.engine.cio.CIO
import io.ktor.client.plugins.api.createClientPlugin
import io.ktor.client.plugins.defaultRequest
import io.ktor.client.request.HttpRequestBuilder
import io.ktor.client.request.header
import io.ktor.server.testing.ApplicationTestBuilder
import java.util.Collections
import java.util.WeakHashMap

// Local-API hardening: every `/api` route needs the per-start token in `X-Lapis-Token`. Existing route tests obtain it
// here instead of weakening any assertion; the dedicated denial tests live in `ApiAccessGuardTest`.

/** The token of fixtures that build [BrowserApiDependencies] by hand (one shared instance, like production's one per start). */
internal val TEST_API_TOKEN: CallSessionToken = CallSessionToken.generate()

private val apiClients = Collections.synchronizedMap(WeakHashMap<ApplicationTestBuilder, HttpClient>())

/** The test-host client of this `testApplication`, sending [TEST_API_TOKEN] on every request. */
internal val ApplicationTestBuilder.apiClient: HttpClient
    get() =
        apiClients.getOrPut(this) {
            createClient { defaultRequest { header(API_TOKEN_HEADER, TEST_API_TOKEN.hex) } }
        }

/** Adds the token of [server] to one request (multi-node tests have one token per server). */
internal fun HttpRequestBuilder.apiToken(server: BrowserServer) {
    header(API_TOKEN_HEADER, server.apiTokenForTesting.hex)
}

/** The `X-Lapis-Token` header of [server] for a raw or JDK-client request. */
internal fun apiTokenHeader(server: BrowserServer): Pair<String, String> =
    API_TOKEN_HEADER to server.apiTokenForTesting.hex

/**
 * A CIO client that sends the token of whichever of [servers] owns the request's port (the integration tests talk to two
 * nodes, each with its own token). A request to any other port carries no token.
 */
internal fun apiHttpClient(vararg servers: BrowserServer): HttpClient =
    HttpClient(CIO) {
        install(
            createClientPlugin("lapis-api-token") {
                onRequest { request, _ ->
                    val owner = servers.firstOrNull { it.boundPort == request.url.port }
                    if (owner != null) request.headers.append(API_TOKEN_HEADER, owner.apiTokenForTesting.hex)
                }
            },
        )
    }
