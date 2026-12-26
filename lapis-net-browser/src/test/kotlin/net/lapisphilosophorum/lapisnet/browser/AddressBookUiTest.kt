package net.lapisphilosophorum.lapisnet.browser

import io.kotest.assertions.withClue
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldNotContain
import kotlinx.coroutines.runBlocking
import net.lapisphilosophorum.lapisnet.dm.DmContent
import net.lapisphilosophorum.lapisnet.dm.DmInboundMessage
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import org.htmlunit.BrowserVersion
import org.htmlunit.WebClient
import org.htmlunit.html.HtmlPage
import java.time.Instant
import kotlin.time.Duration.Companion.seconds

private fun static(name: String): String =
    AddressBookUiTest::class.java
        .getResourceAsStream("/static/$name")!!
        .readBytes()
        .toString(Charsets.UTF_8)

private fun between(
    text: String,
    from: String,
    to: String,
): String {
    val start = text.indexOf(from)
    check(start >= 0) { "missing $from" }
    val end = text.indexOf(to, start)
    check(end >= 0) { "missing $to" }
    return text.substring(start, end)
}

private fun client() =
    WebClient(BrowserVersion.CHROME).also {
        it.options.isThrowExceptionOnScriptError = true
        it.options.isThrowExceptionOnFailingStatusCode = false
        it.options.isCssEnabled = false
        it.options.isFetchPolyfillEnabled = true
    }

private fun HtmlPage.ev(code: String): String = executeJavaScript(code).javaScriptResult?.toString() ?: "null"

private fun WebClient.waitUntil(
    what: String,
    condition: () -> Boolean,
) {
    val deadline = System.nanoTime() + 30_000_000_000L
    while (System.nanoTime() < deadline) {
        waitForBackgroundJavaScript(200)
        if (condition()) return
    }
    error("timed out waiting for: $what")
}

class AddressBookUiTest :
    FunSpec({
        test("the form has labelled fields, a described hint and a status region") {
            val html = static("address-book.html")
            for (id in listOf("ab-key", "ab-name", "ab-note")) {
                html shouldContain """<label for="$id">"""
                Regex("""id="$id"[^>]*aria-describedby="ab-hint"""").containsMatchIn(html) shouldBe true
            }
            html shouldContain "Only on this device. Never sent or published."
            html shouldContain """<p id="ab-status" role="status"></p>"""
            html shouldContain """<div class="ab-confirm" role="group" hidden>"""
            html shouldContain """<h2 id="ab-list-heading" tabindex="-1">"""
            val js = static("address-book-page.js")
            js shouldContain "confirm.setAttribute(\"aria-labelledby\", confirmText.id)"
            js shouldContain "aria-invalid"
            js shouldContain
                "\"Remove your name for \" + entry.fingerprint + \"? Messages and contacts are not affected. " +
                "This cannot be undone.\""
        }

        test("every page links to the address book and loads the helper between auth.js and its own script") {
            for (page in listOf("index.html", "dm.html", "mail.html", "call.html")) {
                withClue(page) { static(page) shouldContain """href="/address-book.html"""" }
            }
            for (page in listOf("index.html", "dm.html", "mail.html", "call.html", "address-book.html")) {
                val scripts =
                    Regex("<script src=\"([^\"]+)\"").findAll(static(page)).map { it.groupValues[1] }.toList()
                withClue(page) { scripts.take(2) shouldBe listOf("/auth.js", "/addressbook.js") }
                withClue(page) { static(page).lowercase() shouldNotContain "petname" }
            }
        }

        test("the address book scripts never write markup") {
            for (file in listOf("addressbook.js", "address-book-page.js")) {
                val js = static(file)
                for (sink in listOf("innerHTML", "insertAdjacentHTML", "outerHTML", "document.write")) {
                    withClue("$file $sink") { js shouldNotContain sink }
                }
            }
        }

        test("what is sent to others never contains a local name") {
            val dm = static("dm.js")
            dm shouldContain "const senderLabel = wireSafeLabel(sourcePeerHex);"
            val dmWire = between(dm, "function wireSafeLabel(", "}")
            dmWire shouldContain "LapisAddressBook.wireSafeLabel("
            val dmForward = between(dm, "function beginForward(", "function cancelForward(")
            dmForward shouldContain "From: ${'$'}{senderLabel}"
            for (forbidden in listOf("textLabel", "renderKeyLabel", "petname")) dmForward shouldNotContain forbidden

            val quote = between(static("mail.js"), "const quote =", "forwardInsertedBody =")
            quote shouldContain "LapisAddressBook.wireSafeLabel("
            for (forbidden in listOf("textLabel", "renderKeyLabel", "petname")) quote shouldNotContain forbidden

            val safe = between(static("addressbook.js"), "function wireSafeLabel(", "function paintLabel(")
            safe shouldNotContain "entry"

            val notify = between(static("call.js"), "function notifyIncoming(", "function loadStatus(")
            notify shouldContain "shortFingerprint(evt.peerFingerprint)"
            for (forbidden in listOf("textLabel", "renderKeyLabel", "petname", "entryFor")) {
                notify shouldNotContain forbidden
            }
        }

        test("a name appears with the fingerprint in the DM page, and the forward quote does not carry it")
            .config(timeout = 90.seconds) {
                val server = startWiredTestServer()
                val web = client()
                try {
                    val peer = DualKeyIdentity.generate().secp256k1KeyPair.publicKey
                    val other = DualKeyIdentity.generate().secp256k1KeyPair.publicKey
                    for (sender in listOf(peer, other)) {
                        server.dmStoreForTesting.recordInbound(
                            DmInboundMessage(
                                sender,
                                ByteArray(0),
                                DmContent("hello"),
                                false,
                                sender.bytes,
                                Instant.now().epochSecond,
                            ),
                        )
                        server.acceptedContactsForTesting().accept(sender)
                    }
                    runBlocking {
                        server.addressBookForTesting.put(peer, "<img src=x onerror=alert(1)>", "", false)
                    }
                    val page =
                        web.getPage<HtmlPage>(
                            "http://127.0.0.1:${server.boundPort}/dm.html#t=${server.apiTokenForTesting.hex}",
                        )
                    web.waitUntil("list") {
                        page.ev("document.querySelectorAll('.dm-conversation-item .petname').length") != "0"
                    }
                    page.ev("openConversation('${hexOfKey(peer)}')")
                    web.waitUntil("thread") { page.ev("document.querySelectorAll('.dm-forward-button').length") == "1" }
                    page.ev("document.querySelector('#dm-thread-peer .petname').textContent") shouldBe
                        "\u201c<img src=x onerror=alert(1)>\u201d"
                    page.ev("document.querySelector('#dm-thread-peer .fp').textContent") shouldBe peer.fingerprint()
                    page.ev("document.querySelector('#dm-thread-name-link').textContent") shouldBe "Edit name"
                    page.ev("document.querySelectorAll('img').length") shouldBe "0"
                    // forward to the other conversation: the quote names the sender by fingerprint only
                    page.ev("document.querySelector('.dm-forward-button').click()")
                    web.waitUntil("targets") {
                        page.ev("document.querySelectorAll('.dm-forward-target option').length") == "1"
                    }
                    page.ev("document.querySelector('.dm-forward-continue').click()")
                    web.waitUntil("quote") { page.ev("document.getElementById('dm-compose-body').value") != "" }
                    val quote = page.ev("document.getElementById('dm-compose-body').value")
                    quote shouldContain "From: "
                    quote shouldNotContain "onerror"
                } finally {
                    web.close()
                    server.stop()
                }
            }

        test("the page saves from the fragment, warns about a similar name and removes after a confirmation")
            .config(timeout = 90.seconds) {
                val server = startWiredTestServer()
                val web = client()
                try {
                    val first = DualKeyIdentity.generate().secp256k1KeyPair.publicKey
                    val second = DualKeyIdentity.generate().secp256k1KeyPair.publicKey
                    runBlocking { server.addressBookForTesting.put(first, "Alice", "", false) }
                    val page =
                        web.getPage<HtmlPage>(
                            "http://127.0.0.1:${server.boundPort}/address-book.html#t=${server.apiTokenForTesting.hex}",
                        )
                    web.waitUntil("list") { page.ev("document.querySelectorAll('.ab-item').length") == "1" }

                    fun value(
                        id: String,
                        text: String,
                    ) = page.ev("document.getElementById('$id').value = '$text'")

                    fun click(selector: String) = page.ev("document.querySelector('$selector').click()")

                    fun status() = page.ev("document.getElementById('ab-status').textContent")

                    click("#ab-save")
                    page.ev("document.getElementById('ab-key').getAttribute('aria-invalid')") shouldBe "true"
                    page.ev("document.activeElement.id") shouldBe "ab-key"

                    value("ab-key", hexOfKey(second))
                    value("ab-name", "A1ice")
                    click("#ab-save")
                    web.waitUntil("warning") { status().startsWith("Not saved yet.") }
                    status() shouldContain first.fingerprint()
                    page.ev("document.getElementById('ab-save-anyway').hidden") shouldBe "false"
                    click("#ab-save-anyway")
                    web.waitUntil("saved") { status() == "Saved. Shown only on this device." }
                    web.waitUntil("two") { page.ev("document.querySelectorAll('.ab-item').length") == "2" }

                    click(".ab-item .ab-remove")
                    page.ev("document.activeElement.className") shouldContain "ab-confirm-cancel"
                    click(".ab-item .ab-confirm-remove")
                    web.waitUntil("one") { page.ev("document.querySelectorAll('.ab-item').length") == "1" }
                    web.waitUntil("focus") { page.ev("document.activeElement.id") == "ab-list-heading" }
                } finally {
                    web.close()
                    server.stop()
                }
            }

        test("the fragment fills in the key and leaves the address bar").config(timeout = 90.seconds) {
            val server = startWiredTestServer()
            val web = client()
            try {
                val hex = hexOfKey(DualKeyIdentity.generate().secp256k1KeyPair.publicKey)
                val base = "http://127.0.0.1:${server.boundPort}"
                web.getPage<HtmlPage>("$base/address-book.html#t=${server.apiTokenForTesting.hex}")
                web.waitForBackgroundJavaScript(1_000)
                val page = web.getPage<HtmlPage>("$base/address-book.html?again#key=$hex")
                web.waitUntil("key") { page.ev("document.getElementById('ab-key').value") == hex }
                page.ev("location.hash") shouldBe ""
            } finally {
                web.close()
                server.stop()
            }
        }
    })
