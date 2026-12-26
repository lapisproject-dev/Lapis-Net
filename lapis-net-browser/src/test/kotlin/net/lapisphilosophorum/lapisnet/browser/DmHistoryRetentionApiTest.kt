package net.lapisphilosophorum.lapisnet.browser

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldNotContain
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import net.lapisphilosophorum.lapisnet.dm.DmContent
import net.lapisphilosophorum.lapisnet.dm.DmDeliveryState
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import java.nio.file.Files
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeoutException

private const val PATH = "/api/dm/history-retention"

private fun call(
    server: BrowserServer,
    method: String,
    path: String,
    origin: String = "http://127.0.0.1:${server.boundPort}",
    authenticate: Boolean = true,
) = rawHttp(
    server.boundPort,
    method,
    path,
    mapOf("Host" to "127.0.0.1:${server.boundPort}", "Origin" to origin),
    "",
    authenticate,
)

private fun resource(name: String): String =
    DmHistoryRetentionApiTest::class.java
        .getResourceAsStream("/static/$name")!!
        .readBytes()
        .toString(Charsets.UTF_8)

class DmHistoryRetentionApiTest :
    FunSpec({
        test("status and acknowledge are guarded, carry only numbers and identifiers, and survive a restart") {
            val identity = DualKeyIdentity.generate()
            val directory = Files.createTempDirectory("dm-retention-api")
            val peer = DualKeyIdentity.generate().secp256k1KeyPair.publicKey
            val first = startWiredTestServer(identity, dataDirectory = directory)
            try {
                first.dmStoreForTesting.recordOutbound(peer, DmContent("very private"), DmDeliveryState.SENT)
                call(first, "GET", PATH, authenticate = false).first shouldBe 401
                call(first, "GET", PATH, origin = "http://evil.example").first shouldBe 403
                call(first, "POST", "$PATH/acknowledge", authenticate = false).first shouldBe 401
                call(first, "POST", "$PATH/acknowledge", origin = "http://evil.example").first shouldBe 403

                val (status, body) = call(first, "GET", PATH)
                status shouldBe 200
                Json.parseToJsonElement(body).jsonObject.keys shouldBe
                    setOf(
                        "state",
                        "retentionDays",
                        "nextDeletionMonth",
                        "nextDeletionDate",
                        "migrationMonth",
                        "showNotice",
                        "pausedSinceUptimeHours",
                        "pauseReason",
                        "clockAheadDays",
                        "deferredUntilDate",
                    )
                body shouldContain "\"retentionDays\":90"
                body shouldNotContain "very private"
                body shouldNotContain hexOfKey(peer)
                call(first, "POST", "$PATH/acknowledge").first shouldBe 200
                // "{peerHex}" still works next to the constant segment
                call(first, "GET", "/api/dm/${hexOfKey(peer)}").second shouldContain "very private"
                call(first, "GET", "/api/dm/history-retentio").first shouldBe 400
            } finally {
                first.stop()
            }

            val keys = directory.resolve(DM_HISTORY_DIRECTORY).resolve("keys.bin")
            Files.delete(keys)
            val second = startWiredTestServer(identity, dataDirectory = directory)
            try {
                call(second, "GET", PATH).second shouldContain "\"state\":\"keys-missing\""
                call(second, "POST", "$PATH/acknowledge").first shouldBe 409
                Files.exists(keys) shouldBe false
            } finally {
                second.stop()
            }
        }

        test("a busy or closing history writer is reported, not waited for or thrown") {
            acknowledgeUnlessBusy { throw TimeoutException() } shouldBe null
            acknowledgeUnlessBusy { throw RejectedExecutionException() } shouldBe null
        }

        test("the DM page shows fixed texts with the right roles and writes them as text only") {
            val html = resource("dm.html")
            html shouldContain """<div id="dm-history-alert" role="alert" hidden>"""
            html shouldContain
                """<div id="dm-history-notice" role="region" aria-label="Message history notice" hidden>"""
            html shouldContain """<p id="dm-history-notice-error" role="alert"></p>"""
            html shouldContain """<p id="dm-history-retention" class="node-status-note"></p>"""
            html shouldContain
                """<button type="button" class="btn-secondary" id="dm-history-acknowledge">Acknowledged</button>"""
            val js = resource("dm.js")
            listOf("keys-unreadable", "keys-missing", "keys-newer-format", "paused-clock", "deferred-change", "never")
                .forEach { js shouldContain "\"$it\"" }
            listOf("clock-implausible", "anchor-mismatch", "Paused:", "Not saved:").forEach { js shouldContain it }
            js shouldNotContain ".innerHTML"
            js shouldNotContain "insertAdjacentHTML"
            resource("index.html") shouldContain """<li id="node-status-dm-history">"""
            resource("app.js") shouldContain "/api/dm/history-retention"
        }

        test("the DM history is closed before the final rollback checkpoint") {
            val identity = DualKeyIdentity.generate()
            val directory = Files.createTempDirectory("dm-retention-stop")
            val peer = DualKeyIdentity.generate().secp256k1KeyPair.publicKey
            val first = startWiredTestServer(identity, dataDirectory = directory)
            // written only by the close of the history (the flush delay has not passed)
            first.dmStoreForTesting.recordOutbound(peer, DmContent("last words"), DmDeliveryState.SENT)
            first.stop()
            val second = startWiredTestServer(identity, dataDirectory = directory)
            try {
                val status = second.integrityForTesting.status()
                status.uncertain shouldBe 0
                status.unknown shouldBe 0
                status.older shouldBe 0
            } finally {
                second.stop()
            }
        }
    })
