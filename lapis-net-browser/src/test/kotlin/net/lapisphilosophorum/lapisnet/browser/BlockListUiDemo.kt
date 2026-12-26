package net.lapisphilosophorum.lapisnet.browser

import io.kotest.core.spec.style.FunSpec
import kotlinx.coroutines.runBlocking
import net.lapisphilosophorum.lapisnet.browser.blocklist.BlockState
import net.lapisphilosophorum.lapisnet.dm.DmContent
import net.lapisphilosophorum.lapisnet.dm.DmInboundMessage
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import java.nio.file.Files
import java.nio.file.Path
import java.time.Instant
import kotlin.time.Duration.Companion.minutes

private fun demoPost(
    server: BrowserServer,
    path: String,
    body: String,
) = rawHttp(
    server.boundPort,
    "POST",
    path,
    mapOf(
        "Host" to "127.0.0.1:${server.boundPort}",
        "Origin" to "http://127.0.0.1:${server.boundPort}",
        "Content-Type" to "application/json",
    ),
    body,
)

/**
 * Not a test: starts wired nodes with sample data so that the rendered mute and block UI can be inspected in a real
 * browser. Runs only with `-Dlapisnet.uiDemo=true`; it writes the start links to `build/bl-demo-url.txt` and blocks
 * until `build/bl-demo-stop` exists.
 */
class BlockListUiDemo :
    FunSpec({
        test("serve the block list UI with sample data")
            .config(enabled = System.getProperty("lapisnet.uiDemo") == "true", timeout = 40.minutes) {
                val identityA = DualKeyIdentity.generate()
                val identityB = DualKeyIdentity.generate()
                val damagedOwner = DualKeyIdentity.generate()
                val damagedDirectory = Files.createTempDirectory("bl-demo-damaged")
                startWiredTestServer(damagedOwner, dataDirectory = damagedDirectory).also {
                    runBlocking {
                        it.blockListForTesting.put(identityB.secp256k1KeyPair.publicKey, BlockState.BLOCK)
                    }
                    it.stop()
                }
                Files.write(damagedDirectory.resolve(BLOCK_LIST_DIRECTORY).resolve(BLOCK_LIST_FILE), ByteArray(10))
                val damaged = startWiredTestServer(damagedOwner, dataDirectory = damagedDirectory)
                val a = startWiredTestServer(identityA)
                val b = startWiredTestServer(identityB)
                try {
                    val keyB = identityB.secp256k1KeyPair.publicKey
                    val address =
                        b.nodeForTesting
                            .listenAddresses()
                            .first()
                            .withP2P(b.nodeForTesting.peerId)
                            .toString()
                    demoPost(a, "/api/peers/connect", """{"multiaddr":"$address"}""")
                    demoPost(a, "/api/trust", """{"targetPublicKeyHex":"${hexOfKey(keyB)}","trustMicros":900000}""")
                    repeat(30) { attempt ->
                        if (!rawHttp(a.boundPort, "GET", "/api/timeline").second.contains("Hello from B")) {
                            demoPost(b, "/api/posts", """{"text":"Hello from B ($attempt)"}""")
                        }
                        Thread.sleep(500)
                    }
                    demoPost(a, "/api/posts", """{"text":"A post of my own"}""")
                    val blocked = DualKeyIdentity.generate().secp256k1KeyPair.publicKey
                    for (sender in listOf(keyB, blocked)) {
                        a.dmStoreForTesting.recordInbound(
                            DmInboundMessage(
                                sender,
                                ByteArray(0),
                                DmContent("Hi, it is me."),
                                false,
                                sender.bytes,
                                Instant.now().epochSecond,
                            ),
                        )
                        a.acceptedContactsForTesting().accept(sender)
                    }
                    runBlocking {
                        a.addressBookForTesting.put(
                            keyB,
                            "\u05d3\u05d5\u05d3 \u05d1\u05df-\u05d2\u05d5\u05e8\u05d9\u05d5\u05df",
                            "",
                            true,
                        )
                        a.addressBookForTesting.put(blocked, "Maximilian Johannes von Langenbeck-Oha", "", true)
                        a.blockListForTesting.put(keyB, BlockState.MUTE)
                        a.blockListForTesting.put(blocked, BlockState.BLOCK)
                    }
                    val build = Path.of("build")
                    Files.createDirectories(build)
                    Files.deleteIfExists(build.resolve("bl-demo-stop"))
                    Files.writeString(
                        build.resolve("bl-demo-url.txt"),
                        "http://127.0.0.1:${a.boundPort} ${a.apiTokenForTesting.hex} " +
                            "http://127.0.0.1:${damaged.boundPort} ${damaged.apiTokenForTesting.hex} " +
                            "${hexOfKey(blocked)}\n",
                    )
                    val deadline = System.nanoTime() + 30L * 60 * 1_000_000_000
                    while (!Files.exists(build.resolve("bl-demo-stop")) && System.nanoTime() < deadline) {
                        Thread.sleep(500)
                    }
                    Files.deleteIfExists(build.resolve("bl-demo-url.txt"))
                } finally {
                    a.stop()
                    b.stop()
                    damaged.stop()
                }
            }
    })
