package net.lapisphilosophorum.lapisnet.browser

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldNotContain
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import net.lapisphilosophorum.lapisnet.browser.addressbook.PutOutcome
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import kotlin.time.Duration.Companion.seconds

private val json = Json { ignoreUnknownKeys = true }

private fun newKey() = DualKeyIdentity.generate().secp256k1KeyPair.publicKey

private fun BrowserServer.headers(): Map<String, String> =
    mapOf(
        "Host" to "127.0.0.1:$boundPort",
        "Origin" to "http://127.0.0.1:$boundPort",
        "Content-Type" to "application/json",
    )

private fun BrowserServer.call(
    method: String,
    path: String,
    body: String? = null,
    headers: Map<String, String> = headers(),
    authenticate: Boolean = true,
) = rawHttpResponse(boundPort, method, path, headers, body, authenticate)

private fun BrowserServer.put(
    hex: String,
    body: String,
) = call("PUT", "/api/address-book/$hex", body)

/** A chunked request without `Content-Length`. */
private fun chunkedPut(
    server: BrowserServer,
    hex: String,
    body: String,
): Int =
    java.net.Socket("127.0.0.1", server.boundPort).use { socket ->
        socket.soTimeout = 30_000
        val request =
            "PUT /api/address-book/$hex HTTP/1.1\r\nHost: 127.0.0.1:${server.boundPort}\r\n" +
                "Origin: http://127.0.0.1:${server.boundPort}\r\nContent-Type: application/json\r\n" +
                "$API_TOKEN_HEADER: ${server.apiTokenForTesting.hex}\r\nTransfer-Encoding: chunked\r\n" +
                "Connection: close\r\n\r\n${Integer.toHexString(body.length)}\r\n$body\r\n0\r\n\r\n"
        socket.getOutputStream().write(request.toByteArray())
        socket.getOutputStream().flush()
        socket
            .getInputStream()
            .bufferedReader()
            .readLine()
            .split(' ')[1]
            .toInt()
    }

class AddressBookApiRoutingTest :
    FunSpec({
        val identity = DualKeyIdentity.generate()
        lateinit var server: BrowserServer
        beforeSpec { server = startWiredTestServer(identity) }
        afterSpec { server.stop() }

        test("every route needs the token") {
            val hex = hexOfKey(newKey())
            for ((method, path) in listOf(
                "GET" to "/api/address-book",
                "GET" to "/api/address-book/status",
                "PUT" to "/api/address-book/$hex",
                "DELETE" to "/api/address-book/$hex",
            )) {
                server
                    .call(method, path, if (method == "PUT") """{"name":"x"}""" else null, authenticate = false)
                    .status shouldBe 401
            }
        }

        test("a foreign origin can not change the book") {
            val foreign = server.headers() + ("Origin" to "http://evil.example")
            server.call("PUT", "/api/address-book/${hexOfKey(newKey())}", """{"name":"x"}""", foreign).status shouldBe
                403
        }

        test("add, list, status, update and delete; every answer is no-store") {
            val key = newKey()
            val hex = hexOfKey(key)
            val added = server.put(hex.uppercase(), """{"name":"  Carol   K ","note":"met in Jena"}""")
            added.status shouldBe 200
            added.headerValues("cache-control") shouldBe listOf("no-store")
            val saved = json.decodeFromString<AddressBookPutResponse>(added.body)
            saved.persisted shouldBe true
            saved.entry shouldBe
                AddressBookEntryResponse(hex, key.fingerprint(), "Carol K", "met in Jena", false, null)

            val list = server.call("GET", "/api/address-book")
            list.headerValues("cache-control") shouldBe listOf("no-store")
            json.decodeFromString<List<AddressBookEntryResponse>>(list.body).single { it.publicKeyHex == hex } shouldBe
                saved.entry
            val status = server.call("GET", "/api/address-book/status")
            json.decodeFromString<AddressBookStatusResponse>(status.body).max shouldBe 1000
            json.decodeFromString<AddressBookStatusResponse>(status.body).loadState shouldBe "OK"

            // the same key with the same name is not "similar" to itself
            server.put(hex, """{"name":"Carol K","note":""}""").status shouldBe 200

            val deleted = server.call("DELETE", "/api/address-book/$hex")
            deleted.status shouldBe 204
            deleted.headerValues("cache-control") shouldBe listOf("no-store")
            server.call("DELETE", "/api/address-book/$hex").status shouldBe 404
            server.call("DELETE", "/api/address-book/nonsense").status shouldBe 400
        }

        test("every refusal has its code and never echoes the input") {
            val hex = hexOfKey(newKey())

            fun expect(
                path: String,
                body: String,
                status: Int,
                code: String,
                field: String? = null,
            ) {
                val response = server.put(path, body)
                response.status shouldBe status
                val error = json.decodeFromString<AddressBookErrorResponse>(response.body)
                error.code shouldBe code
                error.field shouldBe field
                response.body shouldNotContain "MARKER"
            }
            expect("MARKER", """{"name":"x"}""", 400, "INVALID_KEY", "key")
            expect(hexOfKey(identity.secp256k1KeyPair.publicKey), """{"name":"x"}""", 400, "OWN_KEY", "key")
            expect(hex, """{"name":"  "}""", 400, "NAME_EMPTY", "name")
            expect(hex, """{"name":"${"MARKER".repeat(7)}"}""", 400, "NAME_TOO_LONG", "name")
            expect(hex, """{"name":"MARKER\u202e"}""", 400, "FORBIDDEN_CHARACTER", "name")
            expect(hex, """{"name":"ok","note":"MARKER\r"}""", 400, "FORBIDDEN_CHARACTER", "note")
            expect(hex, """{"name":"ok","note":"${"MARKER".repeat(100)}"}""", 400, "NOTE_TOO_LONG", "note")
            expect(hex, """{"name":"9f8e7d6c5b4a"}""", 400, "NAME_LOOKS_LIKE_FINGERPRINT", "name")
            expect(hex, """{"name":"MARKER","extra":1}""", 400, "INVALID_BODY")
            expect(hex, """MARKER""", 400, "INVALID_BODY")
        }

        test("a similar or mixed-script name needs a confirmation") {
            val first = newKey()
            val second = newKey()
            server.put(hexOfKey(first), """{"name":"Mallory"}""").status shouldBe 200
            val warned = server.put(hexOfKey(second), """{"name":"Ma11ory"}""")
            warned.status shouldBe 409
            json.decodeFromString<AddressBookErrorResponse>(warned.body) shouldBe
                AddressBookErrorResponse("SIMILAR_NAME", listOf(first.fingerprint()), false)
            val confirmed = server.put(hexOfKey(second), """{"name":"Ma11ory","confirmSimilar":true}""")
            confirmed.status shouldBe 200
            json.decodeFromString<AddressBookPutResponse>(confirmed.body).entry.ambiguityReason shouldBe "SAME_NAME"

            val mixed = server.put(hexOfKey(newKey()), """{"name":"P\u0430ul"}""")
            mixed.status shouldBe 409
            json.decodeFromString<AddressBookErrorResponse>(mixed.body) shouldBe
                AddressBookErrorResponse("SIMILAR_NAME", emptyList(), true)
        }

        test("the body limit applies with and without a declared length; other content types are refused") {
            val hex = hexOfKey(newKey())
            val large = """{"name":"x","note":"${"a".repeat(4100)}"}"""
            server.put(hex, large).status shouldBe 413
            chunkedPut(server, hex, large) shouldBe 413
            chunkedPut(server, hex, """{"name":"Chunked Chuck"}""") shouldBe 200
            val plain = server.headers() + ("Content-Type" to "text/plain")
            server.call("PUT", "/api/address-book/$hex", """{"name":"x"}""", plain).status shouldBe 415
        }

        test("a full address book refuses a new key but still updates a known one").config(timeout = 180.seconds) {
            val full = startWiredTestServer(persistAddressBook = false)
            try {
                val known = newKey()
                runBlocking {
                    full.addressBookForTesting.put(known, "entry known", "", true)
                    repeat(999) {
                        full.addressBookForTesting
                            .put(newKey(), "entry $it", "", true)
                            .let { outcome -> (outcome is PutOutcome.Saved) shouldBe true }
                    }
                }
                val refused = full.put(hexOfKey(newKey()), """{"name":"one too many"}""")
                refused.status shouldBe 409
                refused.body shouldContain "LIMIT_REACHED"
                val updated = full.put(hexOfKey(known), """{"name":"renamed"}""")
                updated.status shouldBe 200
                json.decodeFromString<AddressBookPutResponse>(updated.body).persisted shouldBe false
            } finally {
                full.stop()
            }
        }

        test("no other API answer carries a petname") {
            val key = newKey()
            server.put(hexOfKey(key), """{"name":"Zebediah Quux"}""").status shouldBe 200
            for (path in listOf("/api/timeline", "/api/dm", "/api/mail", "/api/mail/sent", "/api/node/status")) {
                server.call("GET", path).body shouldNotContain "Zebediah"
            }
        }
    })
