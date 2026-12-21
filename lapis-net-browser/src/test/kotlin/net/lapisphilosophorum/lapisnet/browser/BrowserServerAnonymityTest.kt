@file:OptIn(net.lapisphilosophorum.lapisnet.onion.ExperimentalOnionApi::class)

package net.lapisphilosophorum.lapisnet.browser

import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldNotContain
import kotlinx.serialization.json.Json
import net.lapisphilosophorum.lapisnet.chain.ElectrumServerConfig
import net.lapisphilosophorum.lapisnet.directory.DirectoryAnonymityMode
import net.lapisphilosophorum.lapisnet.directory.DirectoryModeState
import net.lapisphilosophorum.lapisnet.directory.FileDirectoryModeStore
import net.lapisphilosophorum.lapisnet.dm.DmAnonymousDeliveryException
import net.lapisphilosophorum.lapisnet.dm.DmAnonymousFailure
import net.lapisphilosophorum.lapisnet.dm.DmContent
import net.lapisphilosophorum.lapisnet.dm.DmRoute
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.networking.config.AnonymityMode
import net.lapisphilosophorum.lapisnet.networking.config.NodeWiringOptions
import net.lapisphilosophorum.lapisnet.networking.dcutr.HolePunchMode
import java.net.InetAddress
import java.net.ServerSocket
import java.net.SocketTimeoutException
import java.nio.file.Files
import kotlin.time.Duration.Companion.seconds

private val json = Json { ignoreUnknownKeys = true }

private fun onionThreads(): List<String> =
    Thread
        .getAllStackTraces()
        .keys
        .filter { it.isAlive && (it.name.startsWith("lapis-net-onion") || it.name.startsWith("lapis-net-anonymous")) }
        .map { it.name }

class BrowserServerAnonymityTest :
    FunSpec({
        test(
            "anonymity off: status says so, no runtime, no onion thread, and OFF is persisted",
        ).config(timeout = 90.seconds) {
            val dir = Files.createTempDirectory("browser-anon-off")
            val server = startWiredTestServer(dataDirectory = dir)
            try {
                val port = server.boundPort
                val (code, body) =
                    rawHttp(
                        port,
                        "GET",
                        "/api/node/status",
                        mapOf(
                            "Host" to "127.0.0.1:$port",
                            "Sec-Fetch-Site" to "same-origin",
                        ),
                    )
                code shouldBe 200
                val parsed = json.decodeFromString<NodeStatusResponse>(body)
                parsed.anonymityMode shouldBe "off"
                parsed.anonymityIncomplete shouldBe false
                parsed.guards shouldBe 0
                parsed.activeCircuits shouldBe 0
                parsed.lastAnonymityError shouldBe "none"
                // V0.10.0-J3: no lookup client in mode off, every lookup number is 0
                listOf(
                    parsed.anonymityLookupRequested,
                    parsed.anonymityLookupFound,
                    parsed.anonymityLookupNotFound,
                    parsed.anonymityLookupNotFoundUnconfirmed,
                    parsed.anonymityLookupFailed,
                    parsed.anonymityLookupRejected,
                ).all { it == 0L } shouldBe true
                listOf(
                    parsed.anonymityLookupRelaysAvailable,
                    parsed.anonymityLookupRelaysKnown,
                    parsed.anonymityLookupRelaysOnBackoff,
                ).all { it == 0 } shouldBe true
                server.anonymityRuntimeForTesting.shouldBeNull()
                // normal mode: the direct DM path with the own mailbox topic, exactly as before
                server.mailboxGossipOrNullForTesting.shouldNotBeNull()
                server.dmSessionManagerForTesting.routeMode() shouldBe DmRoute.DIRECT
                // normal mode keeps the per-recipient inbox topic exactly as before
                server.mailInboxForTesting.subscribed shouldBe true
                (server.mailInboxForTesting.topic in server.pubsubForTesting.subscribedTopics()) shouldBe true
                server.anonymityStatus().mode shouldBe "off"
                onionThreads() shouldBe emptyList()
                FileDirectoryModeStore(dir.resolve("directory-mode.state")).load().shouldNotBeNull().mode shouldBe
                    DirectoryAnonymityMode.OFF
                // the connect code works as before
                rawHttp(port, "GET", "/api/connect/info", mapOf("Host" to "127.0.0.1:$port")).first shouldBe 200
            } finally {
                server.stop()
            }
        }

        test(
            "a start in normal mode without any mesh peer keeps ON: a revocation nobody received is not 'sent'",
        ).config(
            timeout = 90.seconds,
        ) {
            val dir = Files.createTempDirectory("browser-anon-retire")
            val identity = DualKeyIdentity.generate()
            FileDirectoryModeStore(dir.resolve("directory-mode.state"))
                .save(DirectoryModeState(DirectoryAnonymityMode.ON, System.currentTimeMillis() - 1000))
            val server = startWiredTestServer(identity = identity, dataDirectory = dir)
            try {
                // OFF is persisted only after a mesh peer received the revocation; a lone test node has none, so the old
                // mode stays and the next start builds a fresh, higher-numbered revocation
                FileDirectoryModeStore(dir.resolve("directory-mode.state")).load().shouldNotBeNull().mode shouldBe
                    DirectoryAnonymityMode.ON
                val own =
                    server.peerDirectoryForDmTesting.lookup(identity.secp256k1KeyPair.publicKey)
                own.shouldNotBeNull().addresses.isNotEmpty() shouldBe true
            } finally {
                server.stop()
            }
        }

        test("anonymity on: a configured Electrum server without SOCKS or opt-in is never contacted").config(
            timeout = 120.seconds,
        ) {
            ServerSocket(0, 10, InetAddress.getLoopbackAddress()).use { electrum ->
                val config =
                    BrowserConfig(
                        NodeWiringOptions(anonymity = AnonymityMode.ON, holePunching = HolePunchMode.OFF),
                        electrum =
                            ElectrumSettings(listOf(ElectrumServerConfig("127.0.0.1", electrum.localPort))),
                    )
                val server = startWiredTestServer(config = config)
                try {
                    val port = server.boundPort
                    val (code, body) =
                        rawHttp(
                            port,
                            "GET",
                            "/api/node/status",
                            mapOf("Host" to "127.0.0.1:$port", "Sec-Fetch-Site" to "same-origin"),
                        )
                    code shouldBe 200
                    body shouldContain "\"mode\":\"blocked_by_anonymity\""
                    body shouldNotContain electrum.localPort.toString() + "\""
                    electrum.soTimeout = 1_000
                    shouldThrow<SocketTimeoutException> { electrum.accept() }
                } finally {
                    server.stop()
                }
            }
        }

        test(
            "anonymity on: status fields, no address anywhere, connect code refused, hole punching off, clean stop",
        ).config(timeout = 120.seconds) {
            val dir = Files.createTempDirectory("browser-anon-on")
            val baseline = onionThreads().size
            val config =
                BrowserConfig(NodeWiringOptions(anonymity = AnonymityMode.ON, holePunching = HolePunchMode.OFF))
            val server = startWiredTestServer(config = config, dataDirectory = dir)
            try {
                val port = server.boundPort
                server.anonymityRuntimeForTesting.shouldNotBeNull()
                // the own direct mailbox topic is NOT subscribed and sends use circuits only; until the runtime is
                // ready a send is refused (no fallback to a direct connection)
                server.mailboxGossipOrNullForTesting.shouldBeNull()
                server.dmSessionManagerForTesting.routeMode() shouldBe DmRoute.CIRCUIT
                val refused =
                    shouldThrow<DmAnonymousDeliveryException> {
                        server.dmSessionManagerForTesting.sendAuto(
                            DualKeyIdentity.generate().secp256k1KeyPair.publicKey,
                            DmContent(body = "no route yet"),
                        )
                    }
                refused.failure shouldBe DmAnonymousFailure.ANONYMITY_NOT_READY
                // mail (wave F2): no per-recipient inbox subscription, no DHT fetcher, no DHT outbox pointers, MAIL advertised
                server.mailInboxForTesting.subscribed shouldBe false
                server.inboxDhtFetcherForTesting.shouldBeNull()
                (server.mailInboxForTesting.topic in server.pubsubForTesting.subscribedTopics()) shouldBe false
                (
                    net.lapisphilosophorum.lapisnet.directory.ANONYMOUS_MAILBOX_GOSSIP_TOPIC in
                        server.pubsubForTesting.subscribedTopics()
                ) shouldBe true
                // a mail send is refused up front while no route exists (no fallback to the direct path)
                val mailPort = port
                val someone =
                    DualKeyIdentity
                        .generate()
                        .secp256k1KeyPair.publicKey.bytes
                        .joinToString("") { "%02x".format(it) }
                val mailRefusal =
                    rawHttp(
                        mailPort,
                        "POST",
                        "/api/mail",
                        mapOf("Host" to "127.0.0.1:$mailPort", "Content-Type" to "application/json"),
                        """{"recipientsHex":["$someone"],"subject":"s","body":"b"}""",
                    )
                mailRefusal.first shouldBe 503
                mailRefusal.second shouldContain "anonymity-not-ready"
                // the periodic maintenance runs once after a second; loopback has no relay at all
                var parsed: NodeStatusResponse
                var body: String
                val deadline = System.nanoTime() + 20_000_000_000L
                do {
                    Thread.sleep(200)
                    body =
                        rawHttp(
                            port,
                            "GET",
                            "/api/node/status",
                            mapOf(
                                "Host" to "127.0.0.1:$port",
                                "Sec-Fetch-Site" to "same-origin",
                            ),
                        ).second
                    parsed = json.decodeFromString<NodeStatusResponse>(body)
                } while (parsed.lastAnonymityError != "insufficient-relays" && System.nanoTime() < deadline)
                parsed.anonymityMode shouldBe "on"
                parsed.anonymityIncomplete shouldBe true
                parsed.lastAnonymityError shouldBe "insufficient-relays"
                (parsed.lastAnonymityErrorAgeSeconds != null) shouldBe true
                parsed.guards shouldBe 0
                parsed.holePunching.mode shouldBe "off"
                parsed.holePunching.active shouldBe false
                for (leak in listOf("127.0.0.1", "/ip4", "/tcp", "12D3Koo", "/p2p/")) body shouldNotContain leak
                // V0.10.0-J3: the lookup numbers come from the runtime (no relay known here), never an identity
                body shouldContain "\"anonymityLookupRequested\""
                body shouldContain "\"anonymityLookupRelaysKnown\""
                val runtimeStatus = server.anonymityStatus()
                parsed.anonymityLookupRelaysKnown shouldBe runtimeStatus.lookupRelaysKnown
                parsed.anonymityLookupRelaysKnown shouldBe 0
                parsed.anonymityLookupRequested shouldBe runtimeStatus.lookupRequested

                // the connect code would hand out the node's address (leak #17)
                for (path in listOf("/api/connect/qr.svg", "/api/connect/info")) {
                    val (code, text) = rawHttp(port, "GET", path, mapOf("Host" to "127.0.0.1:$port"))
                    code shouldBe 409
                    text shouldContain "disabled while anonymity mode is on"
                    text shouldNotContain "lapisnet://"
                }
                // nothing was published from this node itself
                Files.exists(dir.resolve("directory-mode.state")) shouldBe false
            } finally {
                server.stop()
            }
            val deadline = System.nanoTime() + 15_000_000_000L
            while (System.nanoTime() < deadline && onionThreads().size > baseline) Thread.sleep(100)
            onionThreads().size shouldBe baseline
        }

        test("V0.10.0-G: the node status reports the call media policy for off, on and on with the option").config(
            timeout = 180.seconds,
        ) {
            val cases =
                listOf(
                    Triple(NodeWiringOptions(), "direct", false),
                    Triple(
                        NodeWiringOptions(anonymity = AnonymityMode.ON, holePunching = HolePunchMode.OFF),
                        "disabled",
                        true,
                    ),
                    Triple(
                        NodeWiringOptions(
                            anonymity = AnonymityMode.ON,
                            holePunching = HolePunchMode.OFF,
                            anonymityAllowCallMedia = true,
                        ),
                        "exposed",
                        true,
                    ),
                )
            for ((options, expected, anonymous) in cases) {
                val server = startWiredTestServer(config = BrowserConfig(options))
                try {
                    val port = server.boundPort
                    val (code, body) =
                        rawHttp(
                            port,
                            "GET",
                            "/api/node/status",
                            mapOf(
                                "Host" to "127.0.0.1:$port",
                                "Sec-Fetch-Site" to "same-origin",
                            ),
                        )
                    code shouldBe 200
                    json.decodeFromString<NodeStatusResponse>(body).callMedia shouldBe expected
                    (server.anonymityRuntimeForTesting != null) shouldBe anonymous
                } finally {
                    server.stop()
                }
            }
        }

        test("Q18-E: only anonymity mode persists the IPNS high-water mark, and nothing is written without one").config(
            timeout = 120.seconds,
        ) {
            for ((options, persisted) in listOf(
                NodeWiringOptions(holePunching = HolePunchMode.OFF) to false,
                NodeWiringOptions(anonymity = AnonymityMode.ON, holePunching = HolePunchMode.OFF) to true,
            )) {
                val dir = Files.createTempDirectory("browser-ipns-hw")
                val server = startWiredTestServer(config = BrowserConfig(options), dataDirectory = dir)
                try {
                    server.storageForTesting.persistsIpnsHighWater shouldBe persisted
                } finally {
                    server.stop()
                }
                Files.exists(dir.resolve("onion").resolve("ipns-high-water.bin")) shouldBe false
            }
        }
    })
