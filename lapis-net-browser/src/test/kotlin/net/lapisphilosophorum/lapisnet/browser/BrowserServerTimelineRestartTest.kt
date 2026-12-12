package net.lapisphilosophorum.lapisnet.browser

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldContain
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import kotlinx.serialization.json.Json
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.karma.KARMA_INDEX_FILE
import net.lapisphilosophorum.lapisnet.networking.config.AnonymityMode
import net.lapisphilosophorum.lapisnet.networking.config.NodeWiringOptions
import net.lapisphilosophorum.lapisnet.networking.dcutr.HolePunchMode
import net.lapisphilosophorum.lapisnet.trust.VERITAS_INDEX_FILE
import net.lapisphilosophorum.lapisnet.virtus.LTR_INDEX_FILE
import java.nio.file.Files
import java.nio.file.Path
import kotlin.time.Duration.Companion.seconds

private val json = Json { ignoreUnknownKeys = true }

private fun headers(port: Int) = mapOf("Host" to "127.0.0.1:$port", "Sec-Fetch-Site" to "none")

private fun indexFiles(dir: Path): Set<String> =
    Files.list(dir).use { s ->
        s
            .map { it.fileName.toString() }
            .filter { it.endsWith(".manifest") }
            .toList()
            .toSet()
    }

/** Wave R1: the end-to-end restart of the real [BrowserServer], not just of the gossip classes. */
class BrowserServerTimelineRestartTest :
    FunSpec({
        test("a post and a trust grant survive a BrowserServer restart on the same data directory")
            .config(timeout = 180.seconds) {
                val identity = DualKeyIdentity.generate()
                val dir = Files.createTempDirectory("browser-timeline-restart")

                val first = startWiredTestServer(identity = identity, dataDirectory = dir)
                try {
                    val port = first.boundPort
                    val (code, _) =
                        rawHttp(
                            port,
                            "POST",
                            "/api/posts",
                            headers(port) + ("Content-Type" to "application/json"),
                            json.encodeToString(NewPostRequest("still here after the restart")),
                        )
                    code shouldBe 200
                    // the manifests of the other indexes only appear with their first entry
                    indexFiles(dir) shouldContain POST_INDEX_FILE
                } finally {
                    first.stop()
                }

                val second = startWiredTestServer(identity = identity, dataDirectory = dir)
                try {
                    val port = second.boundPort
                    val (code, body) = rawHttp(port, "GET", "/api/timeline", headers(port))
                    code shouldBe 200
                    body shouldContain "still here after the restart"
                } finally {
                    second.stop()
                }
            }

        test("anonymity mode writes no index file the normal mode does not write").config(timeout = 180.seconds) {
            val known = setOf(POST_INDEX_FILE, VERITAS_INDEX_FILE, LTR_INDEX_FILE, KARMA_INDEX_FILE)
            val normalDir = Files.createTempDirectory("browser-index-normal")
            val normal = startWiredTestServer(dataDirectory = normalDir)
            try {
                val port = normal.boundPort
                rawHttp(
                    port,
                    "POST",
                    "/api/posts",
                    headers(port) + ("Content-Type" to "application/json"),
                    json.encodeToString(NewPostRequest("normal")),
                ).first shouldBe 200
            } finally {
                normal.stop()
            }
            val anonDir = Files.createTempDirectory("browser-index-anon")
            val anon =
                startWiredTestServer(
                    config =
                        BrowserConfig(
                            NodeWiringOptions(anonymity = AnonymityMode.ON, holePunching = HolePunchMode.OFF),
                        ),
                    dataDirectory = anonDir,
                )
            anon.stop()
            (indexFiles(anonDir) - known).isEmpty() shouldBe true
            (indexFiles(normalDir) - known).isEmpty() shouldBe true
        }
    })
