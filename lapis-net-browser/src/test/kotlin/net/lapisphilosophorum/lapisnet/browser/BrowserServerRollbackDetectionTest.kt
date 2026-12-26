package net.lapisphilosophorum.lapisnet.browser

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldNotContain
import kotlinx.serialization.json.Json
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.storage.integrity.FileMatch
import net.lapisphilosophorum.lapisnet.storage.integrity.IntegrityCategory
import net.lapisphilosophorum.lapisnet.storage.integrity.IntegrityLocations
import net.lapisphilosophorum.lapisnet.storage.integrity.IntegrityState
import java.nio.file.Files
import java.nio.file.StandardCopyOption

private val json = Json { ignoreUnknownKeys = true }

private fun newContact() = DualKeyIdentity.generate().secp256k1KeyPair.publicKey

private fun nodeStatus(server: BrowserServer): NodeStatusResponse {
    val (status, body) =
        rawHttp(
            server.boundPort,
            "GET",
            "/api/node/status",
            mapOf("Host" to "127.0.0.1:${server.boundPort}", "Sec-Fetch-Site" to "none"),
        )
    status shouldBe 200
    return json.decodeFromString(body)
}

private fun acknowledge(
    server: BrowserServer,
    origin: String = "http://127.0.0.1:${server.boundPort}",
    authenticate: Boolean = true,
): Pair<Int, String> =
    rawHttp(
        server.boundPort,
        "POST",
        "/api/node/integrity/acknowledge",
        mapOf("Host" to "127.0.0.1:${server.boundPort}", "Origin" to origin),
        "",
        authenticate,
    )

private fun resource(name: String): String =
    BrowserServerRollbackDetectionTest::class.java
        .getResourceAsStream("/static/$name")!!
        .readBytes()
        .toString(Charsets.UTF_8)

class BrowserServerRollbackDetectionTest :
    FunSpec({
        test("an older contacts file is reported after a restart, still loaded, and can be acknowledged") {
            val identity = DualKeyIdentity.generate()
            val directory = Files.createTempDirectory("rollback-browser")
            val contacts = directory.resolve(DM_ACCEPTED_CONTACTS_DIRECTORY).resolve("contacts.bin")
            val copy = directory.resolveSibling("${directory.fileName}.contacts-copy")
            val early = newContact()

            val first = startWiredTestServer(identity, dataDirectory = directory)
            try {
                val status = nodeStatus(first).storageIntegrity!!
                status.state shouldBe "baseline-new"
                status.anchor shouldBe "none"
                first.acceptedContactsForTesting().accept(early)
            } finally {
                first.stop()
            }
            Files.copy(contacts, copy)

            val second = startWiredTestServer(identity, dataDirectory = directory)
            try {
                nodeStatus(second).storageIntegrity!!.state shouldBe "ok"
                second.acceptedContactsForTesting().accept(newContact())
            } finally {
                second.stop()
            }
            Files.copy(copy, contacts, StandardCopyOption.REPLACE_EXISTING)

            val third = startWiredTestServer(identity, dataDirectory = directory)
            try {
                val status = nodeStatus(third).storageIntegrity!!
                status.state shouldBe "finding"
                status.older shouldBe 1
                status.missing shouldBe 0
                status.reappeared shouldBe 0
                status.categories shouldBe listOf("contacts")
                // warn only: the old list is still loaded
                third.acceptedContactsForTesting().isAccepted(early) shouldBe true

                acknowledge(third, authenticate = false).first shouldBe 401
                acknowledge(third, origin = "http://evil.example").first shouldBe 403
                third.integrityForTesting.status().state shouldBe IntegrityState.FINDING
                val (code, body) = acknowledge(third)
                code shouldBe 200
                json.decodeFromString<StorageIntegrityResponse>(body).state shouldBe "ok"
                nodeStatus(third).storageIntegrity!!.older shouldBe 0
            } finally {
                third.stop()
            }
            Files.deleteIfExists(copy)
        }

        test("plain restarts of a node with data raise nothing") {
            val identity = DualKeyIdentity.generate()
            val directory = Files.createTempDirectory("rollback-browser-quiet")
            val first = startWiredTestServer(identity, dataDirectory = directory)
            try {
                first.acceptedContactsForTesting().accept(newContact())
            } finally {
                first.stop()
            }
            repeat(2) {
                val next = startWiredTestServer(identity, dataDirectory = directory)
                try {
                    val status = next.integrityForTesting.status()
                    status.state shouldBe IntegrityState.OK
                    status.uncertain shouldBe 0
                } finally {
                    next.stop()
                }
            }
        }

        test("the watched locations use the names the stores use") {
            fun location(category: IntegrityCategory) = IntegrityLocations.DEFAULT.first { it.category == category }
            location(IntegrityCategory.CONTACTS).subdirectory shouldBe DM_ACCEPTED_CONTACTS_DIRECTORY
            location(IntegrityCategory.DM_HISTORY).subdirectory shouldBe DM_HISTORY_DIRECTORY
            location(IntegrityCategory.DM_HISTORY_KEYS).subdirectory shouldBe DM_HISTORY_DIRECTORY
            location(IntegrityCategory.DM_HISTORY_KEYS).match shouldBe FileMatch.Exact("keys.bin")
            IntegrityCategory.DM_HISTORY_KEYS.id shouldBe "dm-history-keys"
            location(IntegrityCategory.MAIL_INBOX).subdirectory shouldBe MAIL_INBOX_DIRECTORY
            location(IntegrityCategory.MAIL_SENT).subdirectory shouldBe MAIL_SENT_DIRECTORY
        }

        test("the warning is a fixed text with alert and status roles, written through textContent only") {
            val html = resource("index.html")
            html shouldContain """<div id="integrity-alert" role="alert" hidden>"""
            html shouldContain """<p id="integrity-status" class="node-status-note" role="status"></p>"""
            val js = resource("app.js")
            val block =
                js.substring(js.indexOf("const INTEGRITY_CATEGORY_LABELS"), js.indexOf("// V0.9.15 status panel."))
            block shouldContain "textContent"
            block shouldNotContain "innerHTML"
            block shouldNotContain "insertAdjacentHTML"
            IntegrityCategory.entries.forEach { block shouldContain "\"${it.id}\":" }
        }
    })
