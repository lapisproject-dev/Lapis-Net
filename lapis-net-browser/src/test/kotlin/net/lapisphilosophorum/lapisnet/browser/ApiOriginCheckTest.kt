package net.lapisphilosophorum.lapisnet.browser

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe

/** Local-API hardening: the token is necessary, and a browser's `Origin` / `Sec-Fetch-Site` on a POST is still checked. */
class ApiOriginCheckTest :
    FunSpec({
        val server = startWiredTestServer()
        val port = server.boundPort
        val base = mapOf("Host" to "127.0.0.1:$port", "Content-Type" to "application/json")

        afterSpec { server.stop() }

        fun post(
            extra: Map<String, String>,
            auth: Boolean = true,
        ): Int = rawHttp(port, "POST", "/api/posts", base + extra, "{}", authenticate = auth).first

        test("a valid token with a foreign Origin is refused with 403") {
            post(mapOf("Origin" to "http://evil.example")) shouldBe 403
        }

        test("a valid token with a loopback Origin of another port is refused with 403") {
            post(mapOf("Origin" to "http://127.0.0.1:${port + 1}")) shouldBe 403
            post(mapOf("Origin" to "http://localhost:${port + 1}")) shouldBe 403
        }

        test("a valid token with Sec-Fetch-Site: cross-site (or same-site) is refused with 403") {
            post(mapOf("Sec-Fetch-Site" to "cross-site")) shouldBe 403
            post(mapOf("Sec-Fetch-Site" to "same-site")) shouldBe 403
        }

        test(
            "a valid token without any Origin is accepted: only a non-browser client sends none, and it needs the token",
        ) {
            val status = post(emptyMap())
            (status != 401 && status != 403) shouldBe true
        }

        test("a valid token with the own Origin passes the guard") {
            val status = post(mapOf("Origin" to "http://127.0.0.1:$port", "Sec-Fetch-Site" to "same-origin"))
            (status != 401 && status != 403) shouldBe true
        }

        test("a bad Origin without the token is still 401 first: no hint about the Origin check") {
            post(mapOf("Origin" to "http://evil.example"), auth = false) shouldBe 401
        }
    })
