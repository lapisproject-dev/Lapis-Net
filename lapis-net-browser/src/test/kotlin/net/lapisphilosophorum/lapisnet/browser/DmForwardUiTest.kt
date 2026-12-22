package net.lapisphilosophorum.lapisnet.browser

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldNotContain
import org.htmlunit.BrowserVersion
import org.htmlunit.ScriptResult
import org.htmlunit.WebClient
import org.htmlunit.html.HtmlPage
import java.net.InetSocketAddress
import java.time.Duration
import java.time.Instant
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.time.Duration.Companion.seconds

/** Wave Q21-DF: the forward UI of `dm.html`/`dm.js`, run by the real page code in HtmlUnit against a stub node. */
internal val PEER_A = "aa".repeat(33)
internal val PEER_B = "bb".repeat(33)
internal val PEER_C = "cc".repeat(33)
internal val PEER_D = "dd".repeat(33)

private fun message(
    direction: String,
    quarantined: Boolean = false,
    body: String = "Hello body",
    attachments: String = "[]",
) = """{"direction":"$direction","body":"$body","attachments":$attachments,"epochSecond":1000,
    "quarantined":$quarantined,"deliveryState":null,"route":"direct"}"""

private val messagesA =
    "[" +
        message(
            "inbound",
            attachments =
                """[{"cid":"a1","name":"one.txt","mime":"text/plain","size":512},
                    {"cid":"a2","name":"<b>two</b>","mime":"text/plain","size":2048}]""",
        ) + "," + message("outbound") + "," + message("inbound", quarantined = true) + "]"

internal fun conversation(
    peer: String,
    accepted: Boolean = true,
    quarantined: Boolean = false,
) = """{"peerPublicKeyHex":"$peer","peerFingerprint":"${peer.take(12)}","accepted":$accepted,
    "lastMessage":${message("inbound", quarantined)}}"""

internal class DmStub(
    private val anonymity: String,
    private val conversations: String,
) {
    @Volatile var gate: CountDownLatch? = null

    @Volatile var status = 200

    @Volatile var acceptedA = false

    /** PEER_D has no history; its acceptance is only visible through the status route. */
    @Volatile var acceptedD = false

    /** What `/remove` answers; anything but 200 is an error with a hostile-looking body. */
    @Volatile var removeStatus = 200
    val contentTypes = CopyOnWriteArrayList<Pair<String, String?>>()

    @Volatile var answer = """{"deliveryState":"SENT","route":"direct","attachments":2}"""
    val posts = CopyOnWriteArrayList<Pair<String, String>>()
    private val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
    val port get() = server.address.port

    init {
        server.executor = Executors.newCachedThreadPool()
        server.createContext("/") { exchange ->
            try {
                route(exchange)
            } catch (_: Exception) {
                // the client may have gone away (aborted request)
            } finally {
                exchange.close()
            }
        }
        server.start()
    }

    private fun respond(
        exchange: HttpExchange,
        code: Int,
        body: String,
        type: String = "application/json",
    ) {
        val bytes = body.toByteArray()
        exchange.responseHeaders.add("Content-Type", type)
        exchange.sendResponseHeaders(code, bytes.size.toLong())
        exchange.responseBody.write(bytes)
    }

    private fun route(exchange: HttpExchange) {
        val path = exchange.requestURI.path
        when {
            path == "/api/node/status" -> respond(exchange, 200, """{"anonymityMode":"$anonymity"}""")
            path == "/api/identity" -> respond(exchange, 200, """{"fingerprint":"ffee"}""")
            path == "/api/dm" ->
                respond(
                    exchange,
                    200,
                    conversations.replace(
                        Regex(
                            "(\"peerPublicKeyHex\":\"$PEER_A\",\"peerFingerprint\":\"[^\"]*\",\"accepted\":)(true|false)",
                        ),
                        "$1$acceptedA",
                    ),
                )
            path.endsWith("/status") ->
                respond(
                    exchange,
                    200,
                    """{"peerPublicKeyHex":"x","accepted":${if (path.contains(PEER_D)) acceptedD else acceptedA}}""",
                )
            path.endsWith("/remove") -> {
                posts += path to exchange.requestBody.readBytes().toString(Charsets.UTF_8)
                contentTypes += path to exchange.requestHeaders.getFirst("Content-Type")
                gate?.await(60, TimeUnit.SECONDS)
                if (removeStatus == 200) {
                    if (path.contains(PEER_D)) acceptedD = false else acceptedA = false
                    respond(exchange, 200, """{"peerPublicKeyHex":"$PEER_A","removed":true}""")
                } else {
                    respond(exchange, removeStatus, """{"error":"<img src=x onerror=alert(1)>"}""")
                }
            }
            path.endsWith("/forward") -> {
                posts += path to exchange.requestBody.readBytes().toString(Charsets.UTF_8)
                gate?.await(60, TimeUnit.SECONDS)
                respond(exchange, status, answer)
            }
            path.endsWith("/accept") -> {
                if (path.contains(PEER_D)) acceptedD = true else acceptedA = true
                respond(exchange, 200, "{}")
            }
            path.startsWith("/api/dm/") -> {
                // like the node: an accepted contact's messages are no longer reported as quarantined
                val thread =
                    if (acceptedA) messagesA.replace("\"quarantined\":true", "\"quarantined\":false") else messagesA
                respond(exchange, 200, if (path.endsWith(PEER_A)) thread else "[]")
            }
            else -> {
                val stream = DmStub::class.java.getResourceAsStream("/static$path")
                if (stream == null) {
                    respond(exchange, 404, "not found", "text/plain")
                } else {
                    val type = if (path.endsWith(".js")) "application/javascript" else "text/html; charset=utf-8"
                    respond(exchange, 200, stream.readBytes().toString(Charsets.UTF_8), type)
                }
            }
        }
    }

    fun stop() {
        gate?.countDown()
        server.stop(0)
    }
}

internal class DmUi(
    val node: DmStub,
    val client: WebClient,
    val page: HtmlPage,
) {
    fun ev(code: String): String = page.executeJavaScript(code).javaScriptResult?.toString() ?: "null"

    fun waitFor(
        what: String,
        condition: () -> Boolean,
    ) {
        val deadline = Instant.now().plus(Duration.ofSeconds(20))
        while (Instant.now().isBefore(deadline)) {
            client.waitForBackgroundJavaScript(200)
            if (condition()) return
        }
        error("timed out waiting for: $what")
    }

    fun click(selector: String) {
        page.executeJavaScript("document.querySelector('$selector').click()")
        client.waitForBackgroundJavaScript(500)
    }

    fun count(selector: String) = ev("document.querySelectorAll('$selector').length").toDouble().toInt()

    fun hidden(id: String) = ev("document.getElementById('$id').hidden") == "true"

    fun disabled(id: String) = ev("document.getElementById('$id').disabled") == "true"

    fun body() = ev("document.getElementById('dm-compose-body').value")

    fun setBody(text: String) = ev("document.getElementById('dm-compose-body').value = '$text'")

    fun status() = ev("document.getElementById('dm-compose-status').textContent")

    fun open(peer: String) {
        ev("openConversation('$peer')")
        client.waitForBackgroundJavaScript(500)
    }

    fun startForward() {
        open(PEER_A)
        waitFor("thread") { count(".dm-forward-button") == 1 }
        click(".dm-forward-button")
        waitFor("targets") { count(".dm-forward-target option") > 0 }
        click(".dm-forward-continue")
        waitFor("banner") { !hidden("dm-forward-banner") }
    }

    fun submit() = click("#dm-compose-submit")
}

internal fun withDmUi(
    anonymity: String = "off",
    conversations: String =
        "[" + conversation(PEER_A) + "," + conversation(PEER_B) + "," +
            conversation(PEER_C, quarantined = true) + "," + conversation(PEER_D, accepted = false) + "]",
    block: (DmUi) -> Unit,
) {
    val node = DmStub(anonymity, conversations)
    val client = WebClient(BrowserVersion.CHROME)
    try {
        client.options.isThrowExceptionOnScriptError = true
        client.options.isThrowExceptionOnFailingStatusCode = false
        client.options.isCssEnabled = false
        client.options.isFetchPolyfillEnabled = true
        val page = client.getPage<HtmlPage>("http://127.0.0.1:${node.port}/dm.html")
        val ui = DmUi(node, client, page)
        ui.waitFor("conversations") { ui.count(".dm-conversation-item") > 0 }
        block(ui)
    } finally {
        client.close()
        node.stop()
    }
}

class DmForwardUiTest :
    FunSpec({
        test("only a received, not quarantined message has the button; the picker offers accepted others only")
            .config(timeout = 90.seconds) {
                withDmUi { ui ->
                    ui.open(PEER_A)
                    ui.waitFor("thread") { ui.count(".dm-message-item") == 3 }
                    ui.count(".dm-forward-button") shouldBe 1
                    ui.ev("document.querySelector('.dm-forward-button').getAttribute('aria-label')") shouldContain
                        "Forward message from aaaaaaaaaaaa ("
                    ui.click(".dm-forward-button")
                    ui.click(".dm-forward-button")
                    ui.waitFor("targets") { ui.count(".dm-forward-target option") > 0 }
                    ui.count(".dm-forward-picker") shouldBe 1
                    // B and the accepted C (whose last message still carries a flag); never the unaccepted D
                    ui.count(".dm-forward-target option") shouldBe 2
                    ui.ev("document.querySelector('.dm-forward-target').value") shouldBe PEER_B
                    ui.ev("document.querySelector('.dm-forward-target').options[1].value") shouldBe PEER_C
                    ui.click(".dm-forward-picker-cancel")
                    ui.count(".dm-forward-picker") shouldBe 0
                }
            }

        test("Accept reloads the thread and the formerly quarantined message gets the button")
            .config(timeout = 90.seconds) {
                withDmUi { ui ->
                    ui.open(PEER_A)
                    ui.waitFor("thread") { ui.count(".dm-message-item") == 3 }
                    ui.count(".dm-forward-button") shouldBe 1
                    ui.click("#dm-accept-button")
                    ui.waitFor("second button") { ui.count(".dm-forward-button") == 2 }
                    ui.count(".dm-message-item") shouldBe 3
                }
            }

        test("without a target the picker shows the fixed text").config(timeout = 90.seconds) {
            withDmUi(conversations = "[" + conversation(PEER_A) + "]") { ui ->
                ui.open(PEER_A)
                ui.waitFor("thread") { ui.count(".dm-forward-button") == 1 }
                ui.click(".dm-forward-button")
                ui.waitFor("empty") { ui.ev("document.querySelector('.dm-forward-empty').hidden") == "false" }
                ui.ev("document.querySelector('.dm-forward-empty').textContent") shouldBe
                    "No other accepted conversation. Open a conversation with the recipient first."
            }
        }

        test("Continue opens the target with banner, quote and rows; Remove and Cancel forward")
            .config(timeout = 90.seconds) {
                withDmUi { ui ->
                    ui.setBody("my draft")
                    ui.startForward()
                    ui.ev("currentPeerHex") shouldBe PEER_B
                    ui.body() shouldBe
                        "my draft\n\n---------- Forwarded message ----------\nFrom: aaaaaaaaaaaa\n\nHello body"
                    ui.ev("document.getElementById('dm-forward-banner-text').textContent") shouldBe
                        "Forwarding a message from aaaaaaaaaaaa with 2 attachment(s). The quote names the sender; you can edit it."
                    ui.count(".dm-forwarded-remove") shouldBe 2
                    ui.ev("document.querySelector('.dm-forwarded-remove').getAttribute('aria-label')") shouldBe
                        "Remove one.txt"
                    ui.disabled("dm-add-attachment") shouldBe true
                    ui.hidden("dm-add-attachment-forward-note") shouldBe false
                    ui.hidden("dm-forward-note") shouldBe false
                    ui.click(".dm-forwarded-remove")
                    ui.count(".dm-forwarded-remove") shouldBe 1
                    ui.submit()
                    ui.waitFor("forwarded") { ui.status() == "Forwarded. SENT" }
                    val (path, body) = ui.node.posts.single()
                    path shouldBe "/api/dm/$PEER_B/forward"
                    body shouldContain
                        "\"sourcePeerHex\":\"$PEER_A\",\"sourceEpochSecond\":1000,\"sourceAttachmentCids\":[\"a2\"]}"
                    body.startsWith("{\"body\":") shouldBe true
                    body shouldNotContain "\"name\""
                    ui.hidden("dm-forward-banner") shouldBe true
                    ui.disabled("dm-add-attachment") shouldBe false
                }
            }

        test("Cancel forward removes only the inserted text; switching the conversation drops the forward")
            .config(timeout = 90.seconds) {
                withDmUi { ui ->
                    ui.setBody("mine")
                    ui.startForward()
                    ui.click("#dm-forward-cancel")
                    ui.body() shouldBe "mine"
                    ui.hidden("dm-forwarded") shouldBe true
                    ui.startForward()
                    ui.open(PEER_D)
                    ui.body() shouldBe "mine"
                    ui.hidden("dm-forward-banner") shouldBe true
                    ui.disabled("dm-add-attachment") shouldBe false
                }
            }

        for ((mode, pending) in listOf(
            "off" to "Fetching the attachments from the original sender (up to 4 minutes)…",
            "on" to "Fetching the attachments from the original sender through circuits (up to 4 minutes)…",
        )) {
            test("pending state locks the form; Stop waiting ignores the late answer (anonymity=$mode)")
                .config(timeout = 90.seconds) {
                    withDmUi(anonymity = mode) { ui ->
                        ui.node.gate = CountDownLatch(1)
                        ui.startForward()
                        ui.submit()
                        ui.waitFor("request") { ui.node.posts.size == 1 }
                        ui.status() shouldBe pending
                        ui.disabled("dm-compose-submit") shouldBe true
                        ui.disabled("dm-forward-cancel") shouldBe true
                        ui.ev("document.querySelector('.dm-forwarded-remove').disabled") shouldBe "true"
                        ui.hidden("dm-stop-waiting") shouldBe false
                        ui.open(PEER_A)
                        ui.ev("currentPeerHex") shouldBe PEER_B
                        ui.click("#dm-stop-waiting")
                        val stopped =
                            "Stopped waiting. The node may still forward the message; check this conversation before trying again."
                        ui.status() shouldBe stopped
                        ui.disabled("dm-compose-submit") shouldBe false
                        ui.hidden("dm-stop-waiting") shouldBe true
                        ui.node.gate!!.countDown()
                        ui.client.waitForBackgroundJavaScript(1_000)
                        ui.status() shouldBe stopped
                        ui.hidden("dm-forward-banner") shouldBe false
                    }
                }
        }

        test("the client timeout says the message may still be forwarded").config(timeout = 90.seconds) {
            withDmUi { ui ->
                ui.ev("window.__dmForwardTimeoutMs = 300")
                ui.startForward()
                // a request that never answers; a really hanging server would starve HtmlUnit's timers
                ui.ev("window.fetch = function () { return new Promise(function () {}); }")
                ui.submit()
                ui.waitFor("timed out") { ui.status().startsWith("Stopped waiting") }
                ui.status() shouldNotContain "Nothing was sent"
                ui.disabled("dm-compose-submit") shouldBe false
            }
        }

        test(
            "every code shows exactly its fixed text; unknown codes and HTML fall back without claiming nothing was sent",
        ).config(timeout = 120.seconds) {
            val fallback =
                "Forwarding did not finish. The node may still forward the message; check this conversation before trying again."
            val sendFailed =
                "Forwarding failed while sending. The message may still arrive; check this conversation before trying again."
            val expected =
                mapOf(
                    "forward-source-not-found" to
                        "The message to forward is no longer on this node (messages are kept only until it restarts). Nothing was sent.",
                    "forward-source-quarantined" to
                        "Accept this contact before forwarding its messages. Nothing was sent.",
                    "recipient-not-reachable-anonymously" to
                        "This person cannot be reached anonymously. Nothing was sent and no attachment was fetched.",
                    "forward-recipient-lost" to
                        "The recipient could no longer be reached after the attachments were fetched. Nothing was sent.",
                    "attachment-too-large-anonymous" to
                        "A forwarded attachment is larger than 4 MiB, the limit in anonymity mode. Remove it and try again. Nothing was sent.",
                    "message-too-large-anonymous" to
                        "This message is too long for anonymity mode (about 5 KB). Nothing was sent.",
                    "attachments-too-large" to
                        "The forwarded attachments exceed the size limit (16 MiB each, 32 MiB in total). Nothing was sent.",
                    "too-many-attachments" to "At most 4 attachments can be forwarded. Nothing was sent.",
                    "attachments-unavailable" to
                        "An attachment could not be fetched: the original sender is offline or no longer has it. Nothing was sent.",
                    "attachment-fetch-timeout" to
                        "Fetching the attachments took too long. Nothing was sent, please try again later.",
                    "attachment-verification-failed" to
                        "A fetched attachment did not match the original. Nothing was sent.",
                    "anonymity-not-ready" to
                        "Anonymity mode is not ready yet. Nothing was sent, please try again shortly.",
                    "rate-limited" to
                        "Circuit builds are being rate limited. Nothing was sent, please try again later.",
                    "dm-send-failed" to sendFailed,
                    "<img src=x onerror=alert(1)>" to fallback,
                    "toString" to fallback,
                )
            withDmUi { ui ->
                ui.startForward()
                ui.node.status = 409
                for ((code, text) in expected) {
                    ui.node.answer = """{"error":"$code"}"""
                    ui.ev("document.getElementById('dm-compose-status').textContent = ''")
                    ui.submit()
                    ui.waitFor(code) { ui.status() == text }
                }
                fallback shouldNotContain "Nothing was sent"
                sendFailed shouldNotContain "Nothing was sent"
                ui.count("img") shouldBe 0
                ScriptResult.isUndefined(ui.page.executeJavaScript("window.__xss")) shouldBe true
            }
        }
    })
