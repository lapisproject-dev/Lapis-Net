package net.lapisphilosophorum.lapisnet.browser

import io.kotest.assertions.withClue
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import java.io.File

/**
 * Local-API hardening: every `/api` route needs the per-start token; only the static UI shell is public. Runs against a
 * real, fully wired [BrowserServer] (raw sockets, because the JDK client cannot set `Host`).
 */
class ApiAccessGuardTest :
    FunSpec({
        val server = startWiredTestServer()
        val port = server.boundPort
        val token = server.apiTokenForTesting.hex
        val peerHex =
            DualKeyIdentity
                .generate()
                .secp256k1KeyPair.publicKey.bytes
                .joinToString("") { "%02x".format(it) }
        val host = mapOf("Host" to "127.0.0.1:$port")
        val ui = host + mapOf("Sec-Fetch-Site" to "same-origin")
        val json = ui + mapOf("Content-Type" to "application/json", "Origin" to "http://127.0.0.1:$port")

        afterSpec { server.stop() }

        fun get(
            path: String,
            auth: Boolean,
            headers: Map<String, String> = ui,
        ): Int = rawHttp(port, "GET", path, headers, authenticate = auth).first

        fun post(
            path: String,
            auth: Boolean,
            body: String = "{}",
        ): Int = rawHttp(port, "POST", path, json, body, authenticate = auth).first

        // one representative per route class: identity, timeline, posts, karma/trust, peers, connect, mail, dm, ltr, node
        val getRoutes =
            listOf(
                "/api/identity",
                "/api/timeline",
                "/api/peers",
                "/api/connect/info",
                "/api/connect/qr.svg",
                "/api/mail",
                "/api/mail/sent",
                "/api/mail/thread/bafkreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "/api/mail/attachment/bafkreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "/api/dm",
                "/api/dm/$peerHex",
                "/api/dm/$peerHex/status",
                "/api/dm/attachment/$peerHex/bafkreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "/api/ltr/records",
                "/api/node/status",
            )
        val postRoutes =
            listOf(
                "/api/posts",
                "/api/karma",
                "/api/trust",
                "/api/ltr/lightning",
                "/api/peers/connect",
                "/api/connect/uri",
                "/api/self-link",
                "/api/mail",
                "/api/dm/$peerHex",
                "/api/dm/$peerHex/accept",
                "/api/dm/$peerHex/remove",
                "/api/dm/$peerHex/forward",
            )

        test("without a token every GET route answers 401 with a fixed body") {
            for (path in getRoutes) {
                val response = rawHttpResponse(port, "GET", path, ui, authenticate = false)
                withClue(path) {
                    response.status shouldBe 401
                    response.body.contains("api token required") shouldBe true
                    response.header("www-authenticate") shouldBe null
                }
            }
        }

        test("without a token every POST route answers 401") {
            for (path in postRoutes) withClue(path) { post(path, auth = false) shouldBe 401 }
        }

        test("with the token no route answers 401 (routes answer on their own terms)") {
            for (path in getRoutes) withClue(path) { (get(path, auth = true) != 401) shouldBe true }
            for (path in postRoutes) withClue(path) { (post(path, auth = true) != 401) shouldBe true }
        }

        test("the identity, timeline, peers, mail list and dm list routes answer 200 with the token") {
            for (path in listOf(
                "/api/identity",
                "/api/timeline",
                "/api/peers",
                "/api/mail",
                "/api/dm",
                "/api/node/status",
            )) {
                withClue(path) { get(path, auth = true) shouldBe 200 }
            }
        }

        test("a wrong token of the right length, a wrong length and non-hex are all 401") {
            val flipped = (if (token[0] == 'a') 'b' else 'a') + token.substring(1)
            val flippedLast = token.dropLast(1) + (if (token.last() == 'a') 'b' else 'a')
            for (candidate in listOf(flipped, flippedLast, token.drop(2), token + "00", "z".repeat(64), "", "  ")) {
                val status = rawHttp(port, "GET", "/api/identity", ui + (API_TOKEN_HEADER to candidate)).first
                withClue("candidate length ${candidate.length}") { status shouldBe 401 }
            }
        }

        test("alternative spellings of an API path never reach a route without the token") {
            for (path in listOf(
                "/%61pi/mail",
                "//api/mail",
                "/api/../api/mail",
                "/API/mail",
                "/api/./mail",
                "/api%2Fmail",
            )) {
                val status = rawHttp(port, "GET", path, ui, authenticate = false).first
                withClue(path) { status shouldBe 401 }
            }
        }

        test("an unknown path is 401 without and 404 with the token") {
            get("/nope", auth = false) shouldBe 401
            get("/api/nope", auth = false) shouldBe 401
            get("/nope", auth = true) shouldBe 404
            get("/api/nope", auth = true) shouldBe 404
        }

        test("every file of the static allow-list is served without a token; HEAD is not refused by the guard either") {
            for (path in PUBLIC_STATIC_PATHS) {
                withClue(path) {
                    get(path, auth = false, headers = host) shouldBe 200
                    // what the static route answers to HEAD is Ktor's business; the guard must not answer 401
                    (rawHttp(port, "HEAD", path, host, authenticate = false).first != 401) shouldBe true
                }
            }
        }

        test("the static allow-list is exactly the shipped static files plus the root, and never names an api path") {
            val dir =
                File(
                    Thread
                        .currentThread()
                        .contextClassLoader
                        .getResource("static")!!
                        .toURI(),
                )
            val shipped =
                dir
                    .listFiles()!!
                    .filter { it.isFile }
                    .map { "/" + it.name }
                    .toSet() + "/"
            PUBLIC_STATIC_PATHS shouldBe shipped
            PUBLIC_STATIC_PATHS.none { it.startsWith("/api") } shouldBe true
        }

        test("a state-changing method on a static path is not public") {
            rawHttp(port, "POST", "/index.html", json, "{}", authenticate = false).first shouldBe 401
        }

        test("the call cookie opens only /api/call/<scope>/ and never another route") {
            val scope = server.callTokenForTesting.scope
            val cookie = host + ("Cookie" to "$CALL_COOKIE_NAME=$token")
            rawHttp(
                port,
                "GET",
                "/api/mail",
                ui + ("Cookie" to "$CALL_COOKIE_NAME=$token"),
                authenticate = false,
            ).first shouldBe
                401
            rawHttp(port, "GET", "/api/identity", cookie, authenticate = false).first shouldBe 401
            // the scoped path with the right cookie passes the access guard (the call guard then answers on its own terms)
            val scoped = rawHttp(port, "GET", "/api/call/$scope/status", cookie, authenticate = false).first
            (scoped != 401) shouldBe true
            // a wrong cookie on the scoped path is refused
            val wrong = host + ("Cookie" to "$CALL_COOKIE_NAME=${"0".repeat(64)}")
            rawHttp(port, "GET", "/api/call/$scope/status", wrong, authenticate = false).first shouldBe 401
        }

        test("POST /api/call/session needs the header; with it the exchange works") {
            val callHeaders = host + mapOf("Content-Type" to "application/json", "Origin" to "http://127.0.0.1:$port")
            val body = """{"token":"$token"}"""
            rawHttp(port, "POST", "/api/call/session", callHeaders, body, authenticate = false).first shouldBe 401
            rawHttp(
                port,
                "POST",
                "/api/call/session",
                callHeaders + (API_TOKEN_HEADER to token),
                body,
                authenticate = false,
            ).first shouldBe 200
        }

        test("the token header of a foreign server is useless: each server has its own token") {
            val other = startWiredTestServer()
            try {
                other.apiTokenForTesting.hex shouldNotBe token
                rawHttp(
                    port,
                    "GET",
                    "/api/identity",
                    ui + (API_TOKEN_HEADER to other.apiTokenForTesting.hex),
                    authenticate = false,
                ).first shouldBe 401
            } finally {
                other.stop()
            }
        }

        test("the start URL and the call URL carry the same token, and toString stays redacted") {
            server.uiUrl shouldBe "http://127.0.0.1:$port/#t=$token"
            server.callRemoteControlUrl.substringAfter("#t=") shouldBe token
            server.apiTokenForTesting.toString().contains(token) shouldBe false
        }
    })
