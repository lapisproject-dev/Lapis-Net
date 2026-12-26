package net.lapisphilosophorum.lapisnet.browser

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldNotContain
import kotlinx.serialization.json.Json
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import java.nio.file.Files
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

private fun BrowserServer.list(): BlockListResponse = json.decodeFromString(call("GET", "/api/block-list").body)

class BlockListApiRoutingTest :
    FunSpec({
        val identity = DualKeyIdentity.generate()
        lateinit var server: BrowserServer
        beforeSpec { server = startWiredTestServer(identity) }
        afterSpec { server.stop() }

        test("every route needs the token and every change the own origin") {
            val hex = hexOfKey(newKey())
            val routes =
                listOf(
                    Triple("GET", "/api/block-list", null),
                    Triple("PUT", "/api/block-list/$hex", """{"state":"MUTE"}"""),
                    Triple("DELETE", "/api/block-list/$hex", null),
                    Triple("POST", "/api/block-list/reset", "{}"),
                )
            val foreign = server.headers() + ("Origin" to "http://evil.example")
            for ((method, path, body) in routes) {
                server.call(method, path, body, authenticate = false).status shouldBe 401
                if (method != "GET") server.call(method, path, body, foreign).status shouldBe 403
            }
            server.list().count shouldBe 0
        }

        test("put, list, change and delete; every answer is no-store") {
            val key = newKey()
            val hex = hexOfKey(key)
            val put = server.call("PUT", "/api/block-list/${hex.uppercase()}", """{"state":"MUTE"}""")
            put.status shouldBe 200
            put.headerValues("cache-control") shouldBe listOf("no-store")
            val saved = json.decodeFromString<BlockListPutResponse>(put.body)
            saved.previous shouldBe null
            saved.persisted shouldBe true
            saved.entry.publicKeyHex shouldBe hex
            saved.entry.fingerprint shouldBe key.fingerprint()

            val changed = server.call("PUT", "/api/block-list/$hex", """{"state":"BLOCK"}""")
            json.decodeFromString<BlockListPutResponse>(changed.body).previous shouldBe "MUTE"
            val listed = server.list()
            listed.loadState shouldBe "OK"
            listed.readOnly shouldBe false
            listed.max shouldBe 1000
            listed.entries.single().state shouldBe "BLOCK"

            val deleted = server.call("DELETE", "/api/block-list/$hex")
            deleted.status shouldBe 200
            deleted.headerValues("cache-control") shouldBe listOf("no-store")
            json.decodeFromString<BlockListDeleteResponse>(deleted.body) shouldBe BlockListDeleteResponse("BLOCK", true)
            server.call("DELETE", "/api/block-list/$hex").status shouldBe 404
        }

        test("every refusal has its code and never echoes the request") {
            val hex = hexOfKey(newKey())

            fun expect(
                path: String,
                body: String,
                status: Int,
                code: String,
                headers: Map<String, String> = server.headers(),
            ) {
                val response = server.call("PUT", "/api/block-list/$path", body, headers)
                response.status shouldBe status
                json.decodeFromString<BlockListErrorResponse>(response.body).code shouldBe code
                response.body shouldNotContain "MARKER"
            }
            expect("MARKER", """{"state":"MUTE"}""", 400, "INVALID_KEY")
            expect(hexOfKey(identity.secp256k1KeyPair.publicKey), """{"state":"MUTE"}""", 400, "OWN_KEY")
            expect(hex, """{"state":"MARKER"}""", 400, "INVALID_BODY")
            expect(hex, """{"state":"MUTE","MARKER":1}""", 400, "INVALID_BODY")
            expect(hex, "MARKER", 400, "INVALID_BODY")
            expect(hex, """{"state":"${"MARKER".repeat(60)}"}""", 413, "BODY_TOO_LARGE")
            expect(
                hex,
                """{"state":"MUTE"}""",
                415,
                "UNSUPPORTED_MEDIA_TYPE",
                server.headers() + ("Content-Type" to "text/plain"),
            )
            server.call("DELETE", "/api/block-list/nonsense").status shouldBe 400
        }

        test("a reset is refused while the list is fine, and needs an empty JSON object") {
            server.call("POST", "/api/block-list/reset", "{}").status shouldBe 409
            server.call("POST", "/api/block-list/reset", """{"x":1}""").status shouldBe 400
        }

        test("the 1001st entry is too many").config(timeout = 120.seconds) {
            val own = startWiredTestServer()
            try {
                repeat(1000) {
                    own.call("PUT", "/api/block-list/${hexOfKey(newKey())}", """{"state":"MUTE"}""").status shouldBe 200
                }
                val over = own.call("PUT", "/api/block-list/${hexOfKey(newKey())}", """{"state":"MUTE"}""")
                over.status shouldBe 413
                json.decodeFromString<BlockListErrorResponse>(over.body).code shouldBe "LIMIT_REACHED"
            } finally {
                own.stop()
            }
        }

        test("a damaged list is read-only until the reset").config(timeout = 90.seconds) {
            val owner = DualKeyIdentity.generate()
            val directory = Files.createTempDirectory("block-list-api-damaged")
            startWiredTestServer(owner, dataDirectory = directory)
                .also { it.call("PUT", "/api/block-list/${hexOfKey(newKey())}", """{"state":"BLOCK"}""") }
                .stop()
            Files.write(directory.resolve(BLOCK_LIST_DIRECTORY).resolve(BLOCK_LIST_FILE), ByteArray(10))
            val damaged = startWiredTestServer(owner, dataDirectory = directory)
            try {
                damaged.list().loadState shouldBe "DAMAGED_SET_ASIDE"
                damaged.list().readOnly shouldBe true
                val hex = hexOfKey(newKey())
                damaged.call("PUT", "/api/block-list/$hex", """{"state":"MUTE"}""").status shouldBe 409
                damaged.call("DELETE", "/api/block-list/$hex").status shouldBe 409
                val reset = damaged.call("POST", "/api/block-list/reset", "{}")
                reset.status shouldBe 200
                json.decodeFromString<BlockListResponse>(reset.body).loadState shouldBe "OK"
                damaged.call("PUT", "/api/block-list/$hex", """{"state":"MUTE"}""").status shouldBe 200
            } finally {
                damaged.stop()
            }
        }
    })
