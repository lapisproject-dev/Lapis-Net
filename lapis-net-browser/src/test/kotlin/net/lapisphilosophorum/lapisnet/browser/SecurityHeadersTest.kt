package net.lapisphilosophorum.lapisnet.browser

import io.kotest.assertions.withClue
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe

/** Local-API hardening: the security headers sit on every response, also on refusals; only `/api` and refusals are `no-store`. */
class SecurityHeadersTest :
    FunSpec({
        val server = startWiredTestServer()
        val port = server.boundPort
        val host = mapOf("Host" to "127.0.0.1:$port", "Sec-Fetch-Site" to "same-origin")

        afterSpec { server.stop() }

        fun RawResponse.shouldCarrySecurityHeaders(referrerPolicy: String = "same-origin") {
            header("x-content-type-options") shouldBe "nosniff"
            header("referrer-policy") shouldBe referrerPolicy
            header("x-frame-options") shouldBe "DENY"
            header("content-security-policy") shouldBe CONTENT_SECURITY_POLICY
        }

        test("static pages, api JSON, 401, 404 and 421 all carry the four headers") {
            val responses =
                mapOf(
                    "static page" to rawHttpResponse(port, "GET", "/index.html", host, authenticate = false),
                    "api json" to rawHttpResponse(port, "GET", "/api/identity", host),
                    "401" to rawHttpResponse(port, "GET", "/api/identity", host, authenticate = false),
                    "404" to rawHttpResponse(port, "GET", "/api/nope", host),
                    "421" to rawHttpResponse(port, "GET", "/api/identity", mapOf("Host" to "evil.example:$port")),
                )
            for ((name, response) in responses) withClue(name) { response.shouldCarrySecurityHeaders() }
            // the call page and the call API never reveal a Referer; every other page may send one to its own origin only
            rawHttpResponse(
                port,
                "GET",
                "/call.html",
                host,
                authenticate = false,
            ).shouldCarrySecurityHeaders("no-referrer")
            responses["421"]!!.status shouldBe 421
            responses["404"]!!.status shouldBe 404
        }

        test("the CSP allows only same-origin scripts and styles and forbids framing and plugins") {
            CONTENT_SECURITY_POLICY.contains("script-src 'self'") shouldBe true
            CONTENT_SECURITY_POLICY.contains("style-src 'self'") shouldBe true
            CONTENT_SECURITY_POLICY.contains("frame-ancestors 'none'") shouldBe true
            CONTENT_SECURITY_POLICY.contains("object-src 'none'") shouldBe true
            CONTENT_SECURITY_POLICY.contains("unsafe") shouldBe false
        }

        test("api responses and refusals are no-store, the static allow-list is not") {
            rawHttpResponse(port, "GET", "/api/identity", host).header("cache-control") shouldBe "no-store"
            rawHttpResponse(port, "GET", "/api/identity", host, authenticate = false).header("cache-control") shouldBe
                "no-store"
            rawHttpResponse(port, "GET", "/index.html", host, authenticate = false).header("cache-control") shouldBe
                null
        }

        test("the call API sends neither a duplicate Cache-Control nor a duplicate Referrer-Policy") {
            val response = rawHttpResponse(port, "GET", "/api/call/${server.callTokenForTesting.scope}/status", host)
            response.headerValues("cache-control").size shouldBe 1
            response.headerValues("referrer-policy").size shouldBe 1
        }

        test("the call page stays unframeable") {
            rawHttpResponse(port, "GET", "/call.html", host, authenticate = false).header("x-frame-options") shouldBe
                "DENY"
        }

        test("no response ever carries a CORS header") {
            val response = rawHttpResponse(port, "GET", "/api/identity", host + ("Origin" to "http://evil.example"))
            response.header("access-control-allow-origin") shouldBe null
        }
    })
