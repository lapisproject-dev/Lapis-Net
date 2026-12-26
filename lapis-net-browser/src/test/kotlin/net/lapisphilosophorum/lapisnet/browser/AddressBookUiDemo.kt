package net.lapisphilosophorum.lapisnet.browser

import io.kotest.core.spec.style.FunSpec
import kotlinx.coroutines.runBlocking
import net.lapisphilosophorum.lapisnet.dm.DmContent
import net.lapisphilosophorum.lapisnet.dm.DmInboundMessage
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
import java.nio.file.Files
import java.nio.file.Path
import java.time.Instant
import kotlin.time.Duration.Companion.minutes

private const val DEMO_PROPERTY = "lapisnet.uiDemo"

private fun connectHeaders(server: BrowserServer) =
    mapOf(
        "Host" to "127.0.0.1:${server.boundPort}",
        "Origin" to "http://127.0.0.1:${server.boundPort}",
        "Content-Type" to "application/json",
    )

private fun post(
    server: BrowserServer,
    path: String,
    body: String,
) = rawHttp(server.boundPort, "POST", path, connectHeaders(server), body)

/**
 * Not a test: starts two wired nodes with sample data so that the rendered address book UI can be inspected in a real
 * browser. Runs only with `-Dlapisnet.uiDemo=true`; it writes the start link to `build/ui-demo-url.txt` and blocks until
 * `build/ui-demo-stop` exists.
 */
class AddressBookUiDemo :
    FunSpec({
        test("serve the address book UI with sample data")
            .config(enabled = System.getProperty(DEMO_PROPERTY) == "true", timeout = 40.minutes) {
                val identityA = DualKeyIdentity.generate()
                val identityB = DualKeyIdentity.generate()
                val a = startWiredTestServer(identityA)
                val b = startWiredTestServer(identityB)
                try {
                    val keyB = identityB.secp256k1KeyPair.publicKey
                    val hexA = hexOfKey(identityA.secp256k1KeyPair.publicKey)
                    val twin: Secp256k1PublicKey = DualKeyIdentity.generate().secp256k1KeyPair.publicKey
                    val address =
                        b.nodeForTesting
                            .listenAddresses()
                            .first()
                            .withP2P(b.nodeForTesting.peerId)
                            .toString()
                    post(a, "/api/peers/connect", """{"multiaddr":"$address"}""")
                    post(a, "/api/trust", """{"targetPublicKeyHex":"${hexOfKey(keyB)}","trustMicros":900000}""")
                    // gossip has no delivery guarantee while the mesh forms: repeat until it arrived
                    repeat(30) { attempt ->
                        val timeline = rawHttp(a.boundPort, "GET", "/api/timeline", connectHeaders(a)).second
                        val inbox = rawHttp(a.boundPort, "GET", "/api/mail", connectHeaders(a)).second
                        if (!timeline.contains("Hello from B")) {
                            post(b, "/api/posts", """{"text":"Hello from B ($attempt)"}""")
                        }
                        if (!inbox.contains("Lunch on Friday")) {
                            post(
                                b,
                                "/api/mail",
                                """{"recipientsHex":["$hexA"],"subject":"Lunch on Friday","body":"Are you in?"}""",
                            )
                        }
                        Thread.sleep(700)
                    }
                    for (sender in listOf(keyB, twin)) {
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
                        a.addressBookForTesting.put(keyB, "Alexandra", "Met at the Jena meetup.\nSecond line.", true)
                        a.addressBookForTesting.put(twin, "A1exandra", "", true)
                        a.addressBookForTesting.put(
                            DualKeyIdentity.generate().secp256k1KeyPair.publicKey,
                            "Maximilian Johannes von Langenbeck-Oha",
                            "",
                            true,
                        )
                    }
                    val build = Path.of("build")
                    Files.createDirectories(build)
                    Files.deleteIfExists(build.resolve("ui-demo-stop"))
                    Files.writeString(
                        build.resolve("ui-demo-url.txt"),
                        "http://127.0.0.1:${a.boundPort}/address-book.html#t=${a.apiTokenForTesting.hex}\n" +
                            "${hexOfKey(keyB)}\n${hexOfKey(twin)}\n",
                    )
                    val deadline = System.nanoTime() + 30L * 60 * 1_000_000_000
                    while (!Files.exists(build.resolve("ui-demo-stop")) && System.nanoTime() < deadline) {
                        Thread.sleep(500)
                    }
                    Files.deleteIfExists(build.resolve("ui-demo-url.txt"))
                } finally {
                    a.stop()
                    b.stop()
                }
            }
    })
