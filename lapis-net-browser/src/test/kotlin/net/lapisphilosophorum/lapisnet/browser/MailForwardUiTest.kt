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

/**
 * Wave Q21-F review fixes: the forward UI of `mail.html`/`mail.js`, run by the real page code in HtmlUnit against a
 * small stub server (anonymity mode on, mail list and `POST /api/mail` under the test's control, so that a hanging
 * handler and a late answer can be played). "Nothing was sent" for the refusal codes is NOT re-proven here: it is
 * covered by `MailApiAnonymousTest` ("forward: every failure is a fixed code, nothing is delivered, the sent folder
 * is unchanged"); this file checks the texts and the page state only.
 */
private const val XSS_SUBJECT = "<img src=x onerror=\"window.__xssFired = true\">"

private val mailsJson =
    """
    [
     {"cid":"m1","sender":"aabbccddeeff00112233445566778899","sentAtEpochSeconds":1,"encryption":"NONE",
      "subject":${jsonString(XSS_SUBJECT)},"bodyPreview":"Hello body","decryptionFailed":false,"threadRootCid":null,
      "attachments":[
        {"cid":"a1","name":"small.txt","mime":"text/plain","size":512,"encrypted":true},
        {"cid":"a2","name":"<b>mid</b>.bin","mime":"application/octet-stream","size":2048,"encrypted":true},
        {"cid":"a3","name":"big.bin","mime":"application/octet-stream","size":3145728,"encrypted":true}]},
     {"cid":"m2","sender":"aabbccddeeff00112233445566778899","sentAtEpochSeconds":2,"encryption":"NONE",
      "subject":"","bodyPreview":"No subject body","decryptionFailed":false,"threadRootCid":null,"attachments":[]},
     {"cid":"m3","sender":"aabbccddeeff00112233445566778899","sentAtEpochSeconds":3,"encryption":"NONE",
      "subject":"Plain","bodyPreview":"Plain body","decryptionFailed":false,"threadRootCid":null,
      "attachments":[{"cid":"a4","name":"nosize.bin","mime":"application/octet-stream","encrypted":true}]}
    ]
    """.trimIndent()

private fun jsonString(text: String): String =
    "\"" +
        text
            .replace("\\", "\\\\")
            .replace("\"", "\\\"")
            .replace("\n", "\\n")
            .replace("\r", "\\r") + "\""

/** Serves the real static files from the classpath and stubs the API routes the mail page calls. */
private class StubNode {
    /** While set, `POST /api/mail` blocks until this latch is released. */
    @Volatile var postGate: CountDownLatch? = null

    @Volatile var postStatus = 200

    @Volatile var postBody = "{}"
    val posts = CopyOnWriteArrayList<String>()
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
        status: Int,
        type: String,
        bytes: ByteArray,
    ) {
        exchange.responseHeaders.add("Content-Type", type)
        exchange.sendResponseHeaders(status, bytes.size.toLong())
        exchange.responseBody.write(bytes)
    }

    private fun route(exchange: HttpExchange) {
        val path = exchange.requestURI.path
        when {
            path == "/api/node/status" ->
                respond(
                    exchange,
                    200,
                    "application/json",
                    """{"anonymityMode":"on"}""".toByteArray(),
                )
            path == "/api/identity" ->
                respond(
                    exchange,
                    200,
                    "application/json",
                    """{"fingerprint":"ffeeddccbbaa"}""".toByteArray(),
                )
            path == "/api/mail/sent" -> respond(exchange, 200, "application/json", "[]".toByteArray())
            path == "/api/mail" && exchange.requestMethod == "POST" -> {
                posts += exchange.requestBody.readBytes().toString(Charsets.UTF_8)
                postGate?.await(60, TimeUnit.SECONDS)
                respond(exchange, postStatus, "application/json", postBody.toByteArray())
            }
            path == "/api/mail" -> respond(exchange, 200, "application/json", mailsJson.toByteArray())
            else -> {
                val name = if (path == "/") "/mail.html" else path
                val stream = StubNode::class.java.getResourceAsStream("/static$name")
                if (stream == null) {
                    respond(exchange, 404, "text/plain", "not found".toByteArray())
                } else {
                    val type =
                        when {
                            name.endsWith(".html") -> "text/html; charset=utf-8"
                            name.endsWith(".js") -> "application/javascript"
                            else -> "application/octet-stream"
                        }
                    respond(exchange, 200, type, stream.readBytes())
                }
            }
        }
    }

    fun stop() {
        postGate?.countDown()
        server.stop(0)
    }
}

private class Ui(
    val node: StubNode,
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

    fun settle() = client.waitForBackgroundJavaScript(500)

    fun value(id: String) = ev("document.getElementById('$id').value")

    fun setValue(
        id: String,
        value: String,
    ) {
        page.executeJavaScript("document.getElementById('$id').value = ${jsonString(value)}")
    }

    fun text(selector: String) = ev("document.querySelector('$selector').textContent")

    fun hidden(id: String) = ev("document.getElementById('$id').hidden") == "true"

    fun disabled(id: String) = ev("document.getElementById('$id').disabled") == "true"

    fun click(id: String) {
        page.executeJavaScript("document.getElementById('$id').click()")
        settle()
    }

    fun forward(index: Int) {
        page.executeJavaScript(
            "document.querySelectorAll('.mail-item')[$index].querySelector('.mail-forward-button').click()",
        )
        settle()
    }

    fun reply(index: Int) {
        page.executeJavaScript(
            "document.querySelectorAll('.mail-item')[$index].querySelector('.mail-reply-button').click()",
        )
        settle()
    }

    fun status() = text("#compose-status")
}

private fun withUi(block: (Ui) -> Unit) {
    val node = StubNode()
    val client = WebClient(BrowserVersion.CHROME)
    try {
        client.options.isThrowExceptionOnScriptError = true
        client.options.isThrowExceptionOnFailingStatusCode = false
        client.options.isCssEnabled = false
        client.options.isFetchPolyfillEnabled = true
        val page = client.getPage<HtmlPage>("http://127.0.0.1:${node.port}/mail.html")
        val ui = Ui(node, client, page)
        ui.waitFor("mail list") { ui.ev("document.querySelectorAll('.mail-item').length") == "3" }
        block(ui)
    } finally {
        client.close()
        node.stop()
    }
}

class MailForwardUiTest :
    FunSpec({
        test(
            "1: a forward appends the quote to the draft, keeps a written subject, fills an empty one",
        ).config(timeout = 90.seconds) {
            withUi { ui ->
                ui.setValue("compose-body", "Draft")
                ui.setValue("compose-subject", "My subject")
                ui.forward(0)
                val body = ui.value("compose-body")
                body.startsWith("Draft\n\n---------- Forwarded message ----------") shouldBe true
                body shouldContain "Hello body"
                ui.value("compose-subject") shouldBe "My subject"
                ui.hidden("compose-forward-banner") shouldBe false
                ui.hidden("compose-forwarded") shouldBe false

                ui.click("compose-forward-clear")
                ui.setValue("compose-subject", "")
                ui.forward(2)
                ui.value("compose-subject") shouldBe "Fwd: Plain"
            }
        }

        test("2: cancel after an unchanged quote restores the draft, empties the subject, hides fieldset and banner")
            .config(timeout = 90.seconds) {
                withUi { ui ->
                    ui.setValue("compose-body", "Draft")
                    ui.forward(2)
                    ui.value("compose-subject") shouldBe "Fwd: Plain"
                    ui.click("compose-forward-clear")
                    ui.value("compose-body") shouldBe "Draft"
                    ui.value("compose-subject") shouldBe ""
                    ui.hidden("compose-forwarded") shouldBe true
                    ui.hidden("compose-forward-banner") shouldBe true
                }
            }

        test("3: cancel after the quote was edited keeps the whole body and a changed subject, removes the attachments")
            .config(timeout = 90.seconds) {
                withUi { ui ->
                    ui.setValue("compose-body", "Draft")
                    ui.forward(0)
                    ui.setValue("compose-body", ui.value("compose-body") + " my own addition")
                    ui.setValue("compose-subject", "Changed")
                    val edited = ui.value("compose-body")
                    ui.click("compose-forward-clear")
                    ui.value("compose-body") shouldBe edited
                    ui.value("compose-subject") shouldBe "Changed"
                    ui.hidden("compose-forwarded") shouldBe true
                    ui.ev("document.querySelectorAll('#compose-forwarded-rows .mail-attachment-row').length") shouldBe
                        "0"
                }
            }

        test("4: a second forward replaces the first quote").config(timeout = 90.seconds) {
            withUi { ui ->
                ui.setValue("compose-body", "Draft")
                ui.forward(0)
                ui.forward(2)
                val body = ui.value("compose-body")
                Regex("Forwarded message").findAll(body).count() shouldBe 1
                body shouldContain "Plain body"
                body shouldNotContain "Hello body"
                body.startsWith("Draft\n\n") shouldBe true
            }
        }

        test(
            "5: a reply after a forward removes the quote, the attachments and the forward banner",
        ).config(timeout = 90.seconds) {
            withUi { ui ->
                ui.forward(0)
                ui.reply(2)
                ui.value("compose-body") shouldBe ""
                ui.hidden("compose-forward-banner") shouldBe true
                ui.hidden("compose-forwarded") shouldBe true
                ui.hidden("compose-reply-banner") shouldBe false
            }
        }

        test(
            "6 and 7: while the request hangs everything is locked; Stop waiting frees the form and drops a late answer",
        ).config(timeout = 120.seconds) {
            withUi { ui ->
                ui.node.postGate = CountDownLatch(1)
                ui.setValue("compose-recipients", "02aa")
                ui.forward(0)
                ui.click("compose-submit")
                ui.waitFor("request received") { ui.node.posts.size == 1 }
                ui.status() shouldContain "Fetching the attachments through circuits"
                ui.disabled("compose-submit") shouldBe true
                ui.disabled("compose-forward-clear") shouldBe true
                ui.disabled("compose-reply-clear") shouldBe true
                ui.ev("document.querySelector('.mail-forwarded-remove').disabled") shouldBe "true"
                ui.hidden("compose-stop-waiting") shouldBe false
                ui.ev("document.getElementById('compose-form').getAttribute('aria-busy')") shouldBe "true"

                // clicks on Forward / Reply and on a disabled Remove change nothing
                val bodyBefore = ui.value("compose-body")
                ui.forward(2)
                ui.reply(2)
                ui.click("compose-forward-clear")
                ui.value("compose-body") shouldBe bodyBefore
                ui.hidden("compose-forward-banner") shouldBe false
                ui.hidden("compose-reply-banner") shouldBe true

                // test 7: stop waiting
                ui.click("compose-stop-waiting")
                ui.status() shouldBe
                    "Stopped waiting. The node may still send this mail. Check Sent before sending it again."
                ui.status() shouldNotContain "Nothing was sent"
                ui.disabled("compose-submit") shouldBe false
                ui.hidden("compose-stop-waiting") shouldBe true
                ui.value("compose-body") shouldBe bodyBefore
                ui.hidden("compose-forwarded") shouldBe false

                // the late success answer neither says "Forwarded." nor empties the form
                ui.node.postGate!!.countDown()
                ui.settle()
                ui.status() shouldContain "Stopped waiting"
                ui.value("compose-body") shouldBe bodyBefore
                ui.hidden("compose-forwarded") shouldBe false
            }
        }

        test(
            "6b: after the answer arrives, everything is active again and Stop is hidden",
        ).config(timeout = 120.seconds) {
            withUi { ui ->
                ui.node.postGate = CountDownLatch(1)
                ui.node.postStatus = 409
                ui.node.postBody = """{"error":"attachments-unavailable-anonymous"}"""
                ui.setValue("compose-recipients", "02aa")
                ui.forward(0)
                ui.click("compose-submit")
                ui.waitFor("request received") { ui.node.posts.size == 1 }
                ui.node.postGate!!.countDown()
                ui.waitFor("form active again") { !ui.disabled("compose-submit") }
                ui.hidden("compose-stop-waiting") shouldBe true
                ui.disabled("compose-forward-clear") shouldBe false
                ui.ev("document.querySelector('.mail-forwarded-remove').disabled") shouldBe "false"
                ui.status() shouldBe
                    "An attachment could not be fetched: it is not encrypted, or the original sender is offline or " +
                    "no longer has it. Nothing was sent."
                ui.hidden("compose-forwarded") shouldBe false
            }
        }

        test(
            "6c: an unknown failure does not claim that nothing was sent",
        ).config(timeout = 120.seconds) {
            withUi { ui ->
                ui.node.postGate = CountDownLatch(1)
                ui.node.postStatus = 500
                ui.node.postBody = """{"error":"something-unexpected"}"""
                ui.setValue("compose-recipients", "02aa")
                ui.forward(0)
                ui.click("compose-submit")
                ui.waitFor("request received") { ui.node.posts.size == 1 }
                ui.node.postGate!!.countDown()
                ui.waitFor("form active again") { !ui.disabled("compose-submit") }
                ui.status() shouldNotContain "Nothing was sent"
                ui.status() shouldContain "may or may not have been delivered"
            }
        }

        test(
            "8: aria-labels for Remove, Forward and Reply, including the no-subject case",
        ).config(timeout = 90.seconds) {
            withUi { ui ->
                ui.ev(
                    "document.querySelectorAll('.mail-item')[0].querySelector('.mail-forward-button').getAttribute('aria-label')",
                ) shouldBe
                    "Forward: $XSS_SUBJECT"
                ui.ev(
                    "document.querySelectorAll('.mail-item')[1].querySelector('.mail-forward-button').getAttribute('aria-label')",
                ) shouldBe
                    "Forward: (no subject)"
                ui.ev(
                    "document.querySelectorAll('.mail-item')[1].querySelector('.mail-reply-button').getAttribute('aria-label')",
                ) shouldBe
                    "Reply: (no subject)"
                ui.forward(0)
                ui.ev("document.querySelector('.mail-forwarded-remove').getAttribute('aria-label')") shouldBe
                    "Remove small.txt"
                ui.text("#compose-forward-target") shouldBe XSS_SUBJECT
                ui.forward(1)
                ui.text("#compose-forward-target") shouldBe "(no subject)"
            }
        }

        test(
            "9: sizes are shown as B, KiB and MiB; a missing size leaves the field empty",
        ).config(timeout = 90.seconds) {
            withUi { ui ->
                ui.forward(0)
                ui.ev(
                    "Array.prototype.map.call(document.querySelectorAll('.mail-forwarded-size'), function (e) { return e.textContent; }).join('|')",
                ) shouldBe
                    "512 B|2.0 KiB|3.0 MiB"
                ui.forward(2)
                ui.ev("document.querySelector('.mail-forwarded-size').textContent") shouldBe ""
                // edge: just below 1 MiB must not read "1024.0 KiB"
                ui.ev("formatBytes(1048575)") shouldBe "1.0 MiB"
                ui.ev("formatBytes(1023)") shouldBe "1023 B"
            }
        }

        test(
            "10: the status says Forwarded. after a forward and Sent. after a plain send",
        ).config(timeout = 90.seconds) {
            withUi { ui ->
                ui.setValue("compose-recipients", "02aa")
                ui.forward(0)
                ui.click("compose-submit")
                ui.waitFor("forwarded") { ui.status() == "Forwarded." }
                ui.value("compose-body") shouldBe ""
                ui.hidden("compose-forward-banner") shouldBe true
                ui.setValue("compose-body", "plain")
                ui.click("compose-submit")
                ui.waitFor("sent") { ui.status() == "Sent." }
            }
        }

        test("10b: an empty recipient list shows the new sentence text").config(timeout = 90.seconds) {
            withUi { ui ->
                ui.click("compose-submit")
                ui.status() shouldBe "At least one recipient is required."
            }
        }

        test(
            "11: a hostile subject stays text in the list, the banner, the aria-label and the quote",
        ).config(timeout = 90.seconds) {
            withUi { ui ->
                ui.forward(0)
                ui.text("#compose-forward-target") shouldBe XSS_SUBJECT
                ui.value("compose-body") shouldContain "Subject: $XSS_SUBJECT"
                ScriptResult.isUndefined(ui.page.executeJavaScript("window.__xssFired")) shouldBe true
                // exactly the own scripts (auth.js, addressbook.js, mail.js); a hostile subject adds none
                ui.page.getElementsByTagName("script").size shouldBe 3
                ui.page.getElementsByTagName("img").size shouldBe 0
            }
        }
    })
