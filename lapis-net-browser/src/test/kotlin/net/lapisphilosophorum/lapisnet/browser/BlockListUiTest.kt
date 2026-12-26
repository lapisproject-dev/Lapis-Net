package net.lapisphilosophorum.lapisnet.browser

import io.kotest.assertions.withClue
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldNotContain
import kotlinx.coroutines.runBlocking
import net.lapisphilosophorum.lapisnet.browser.blocklist.BlockState
import net.lapisphilosophorum.lapisnet.dm.DmContent
import net.lapisphilosophorum.lapisnet.dm.DmInboundMessage
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
import org.htmlunit.BrowserVersion
import org.htmlunit.WebClient
import org.htmlunit.html.HtmlPage
import java.nio.file.Files
import java.time.Instant
import kotlin.time.Duration.Companion.seconds

private const val RTL_NAME = "\u05d3\u05d5\u05d3"

private fun static(name: String): String =
    BlockListUiTest::class.java
        .getResourceAsStream("/static/$name")!!
        .readBytes()
        .toString(Charsets.UTF_8)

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

private fun newKey() = DualKeyIdentity.generate().secp256k1KeyPair.publicKey

private fun BrowserServer.page(
    web: WebClient,
    name: String,
): HtmlPage = web.getPage("http://127.0.0.1:$boundPort/$name#t=${apiTokenForTesting.hex}")

private fun BrowserServer.state(key: Secp256k1PublicKey) = blockListForTesting.stateOf(key)

private fun HtmlPage.click(selector: String) {
    ev("document.querySelector('$selector').click()")
}

private fun HtmlPage.text(selector: String) = ev("document.querySelector('$selector').textContent")

/** Clicks the first button below [scope] whose text is [text]. */
private fun HtmlPage.press(
    scope: String,
    text: String,
) {
    ev(
        "(function () { var all = document.querySelectorAll('$scope button'); " +
            "for (var i = 0; i < all.length; i++) { " +
            "if (all[i].textContent === '$text') { all[i].click(); return; } } " +
            "throw new Error('no button $text'); })()",
    )
}

private fun BrowserServer.receive(sender: Secp256k1PublicKey) {
    dmStoreForTesting.recordInbound(
        DmInboundMessage(
            sender,
            ByteArray(0),
            DmContent("hello-preview"),
            false,
            sender.bytes,
            Instant.now().epochSecond,
        ),
    )
    acceptedContactsForTesting().accept(sender)
}

class BlockListUiTest :
    FunSpec({
        test("live regions exist from the start and are never hidden") {
            val regions =
                mapOf(
                    "block-list.html" to listOf("bl-status", "bl-load-alert"),
                    "index.html" to listOf("timeline-muted-note", "bl-timeline-status", "bl-page-notice"),
                    "call.html" to listOf("call-block-offer", "bl-page-notice"),
                    "dm.html" to listOf("dm-block-banner", "dm-block-status", "bl-page-notice"),
                    "mail.html" to listOf("mail-block-status", "bl-page-notice"),
                    "address-book.html" to listOf("ab-block-status", "bl-page-notice"),
                )
            for ((page, ids) in regions) {
                for (id in ids) {
                    val tag = Regex("<[a-z]+ id=\"$id\"[^>]*>").find(static(page))?.value
                    withClue("$page $id") {
                        (tag != null) shouldBe true
                        tag!! shouldContain Regex("role=\"(status|alert)\"").find(tag)!!.value
                        tag shouldNotContain "hidden"
                    }
                }
            }
        }

        test("the page states its limits, every page links to it and the ringing panel offers no block") {
            static("block-list.html") shouldContain
                "Only on this device. Never sent, published or shared. Keys are free: a blocked person can write " +
                "from a new key. Posts still pass through your node and stay in the network. Existing messages are " +
                "not deleted. Karma and Veritas of a blocked key still count."
            for (page in listOf("index.html", "dm.html", "mail.html", "call.html", "address-book.html")) {
                withClue(page) { static(page) shouldContain """href="/block-list.html"""" }
            }
            val ringing = static("call.html").substringAfter("id=\"call-ringing\"").substringBefore("</section>")
            ringing shouldNotContain "Block"
            val build =
                static(
                    "call.js",
                ).substringAfter("function buildCard(").substringBefore("function buildExposure(")
            build shouldNotContain "Block"
            static("call.js") shouldContain "MUTED: \"Missed (muted)\""
            val app = static("app.js")
            app shouldContain "splitHidden(posts, (post) => post.authorPublicKeyHex, showMutedPosts)"
            app shouldContain "for (const post of split.visible)"
            for (file in listOf("addressbook.js", "block-list-page.js")) {
                for (sink in listOf("innerHTML", "insertAdjacentHTML", "outerHTML", "document.write")) {
                    withClue("$file $sink") { static(file) shouldNotContain sink }
                }
            }
            static("addressbook.js") shouldNotContain "localStorage"
        }

        test("DM page: mute, change to block and undo; the contact stays unless the box is ticked").config(
            timeout = 120.seconds,
        ) {
            val server = startWiredTestServer()
            val web = client()
            try {
                val peer = newKey()
                server.receive(peer)
                runBlocking { server.addressBookForTesting.put(peer, RTL_NAME, "", true) }
                val page = server.page(web, "dm.html")
                web.waitUntil("list") { page.text("#dm-conversation-list").contains("hello-preview") }
                page.click(".dm-conversation-item")
                web.waitUntil("thread") { page.ev("document.getElementById('dm-thread-panel').hidden") == "false" }
                web.waitForBackgroundJavaScript(1_000)
                page.ev("document.getElementById('dm-mute-button').getAttribute('aria-label')") shouldContain
                    "\u2068$RTL_NAME\u2069"

                page.click("#dm-mute-button")
                web.waitUntil("actions") { page.ev("document.querySelector('.bl-actions button') !== null") == "true" }
                page.press(".bl-actions", "Mute")
                web.waitUntil("muted") { page.text("#dm-block-status").contains("muted.") }
                server.state(peer) shouldBe BlockState.MUTE
                page.text("#dm-block-status") shouldContain "\u2068$RTL_NAME\u2069"
                page.text("#dm-conversation-list .dm-conversation-preview") shouldBe "Muted"
                page.text("#dm-block-banner") shouldBe ""
                page.ev("document.activeElement.id") shouldBe "dm-mute-button"

                page.click("#dm-mute-button")
                web.waitUntil("actions") { page.ev("document.querySelector('.bl-actions button') !== null") == "true" }
                page.press(".bl-actions", "Change to block…")
                page.ev("document.querySelector('.bl-remove-contact').checked") shouldBe "false"
                page.ev("document.activeElement.textContent") shouldBe "Cancel"
                page.press(".bl-actions", "Block")
                web.waitUntil("blocked") { page.text("#dm-block-status").contains("blocked.") }
                server.state(peer) shouldBe BlockState.BLOCK
                page.text("#dm-block-banner") shouldBe "You blocked this key. Earlier messages are kept."
                server.acceptedContactsForTesting().isAccepted(peer) shouldBe true

                page.press("#dm-block-status", "Undo")
                web.waitUntil("undone") { page.text("#dm-block-status").startsWith("Undone:") }
                server.state(peer) shouldBe BlockState.MUTE
                page.text("#dm-block-banner") shouldBe ""

                page.click("#dm-mute-button")
                web.waitUntil("actions") { page.ev("document.querySelector('.bl-actions button') !== null") == "true" }
                page.press(".bl-actions", "Change to block…")
                page.click(".bl-remove-contact")
                page.press(".bl-actions", "Block")
                web.waitUntil("removed") { page.text("#dm-block-status").contains("Removed from contacts") }
                server.acceptedContactsForTesting().isAccepted(peer) shouldBe false
            } finally {
                web.close()
                server.stop()
            }
        }

        test("the list page: add, unblock with undo, and the headings take the focus").config(timeout = 120.seconds) {
            val server = startWiredTestServer()
            val web = client()
            try {
                val key = newKey()
                val page = server.page(web, "block-list.html")
                web.waitUntil("loaded") { page.text("#bl-load-state") == "Loaded" }
                page.ev("document.getElementById('bl-blocked-empty').hidden") shouldBe "false"
                page.ev("document.getElementById('bl-key').value = 'nonsense'")
                page.click("#bl-save")
                page.text("#bl-key-error") shouldContain "valid public key"

                page.ev("document.getElementById('bl-key').value = '${hexOfKey(key)}'")
                page.click("#bl-save")
                web.waitUntil("muted") { page.text("#bl-muted-list").contains("Muted") }
                server.state(key) shouldBe BlockState.MUTE

                page.press("#bl-muted-list", "Unmute")
                web.waitUntil("unmuted") { page.text("#bl-status").contains("no longer") }
                web.waitForBackgroundJavaScript(1_000)
                server.state(key) shouldBe null
                page.ev("document.activeElement.id") shouldBe "bl-muted-heading"
                page.press("#bl-status", "Undo")
                web.waitUntil("back") { page.text("#bl-muted-list").contains("Muted") }
                server.state(key) shouldBe BlockState.MUTE
                page.text("#bl-counter") shouldBe
                    "Refused delivery attempts since start: 0 direct messages, 0 mails, 0 calls"
            } finally {
                web.close()
                server.stop()
            }
        }

        test("a damaged list: notice on other pages, mutations disabled, reset enables them").config(
            timeout = 120.seconds,
        ) {
            val identity = DualKeyIdentity.generate()
            val directory = Files.createTempDirectory("block-list-ui-damaged")
            startWiredTestServer(identity, dataDirectory = directory).also {
                runBlocking { it.blockListForTesting.put(newKey(), BlockState.BLOCK) }
                it.stop()
            }
            Files.write(directory.resolve(BLOCK_LIST_DIRECTORY).resolve(BLOCK_LIST_FILE), ByteArray(10))
            val server = startWiredTestServer(identity, dataDirectory = directory)
            val web = client()
            try {
                val dm = server.page(web, "dm.html")
                web.waitUntil("notice") { dm.text("#bl-page-notice").contains("set aside") }

                val page = server.page(web, "block-list.html")
                web.waitUntil("loaded") { page.text("#bl-load-state") != "Loading…" }
                page.text("#bl-load-state") shouldBe "Could not be read – set aside, nobody is muted or blocked"
                page.text("#bl-load-alert") shouldContain ".unreadable"
                page.ev("document.getElementById('bl-save').disabled") shouldBe "true"
                page.ev("document.getElementById('bl-reset').hidden") shouldBe "false"
                page.click("#bl-reset")
                web.waitUntil("reset") { page.text("#bl-load-state") == "Loaded" }
                page.ev("document.getElementById('bl-save').disabled") shouldBe "false"
                page.text("#bl-load-alert") shouldBe ""
            } finally {
                web.close()
                server.stop()
            }
        }

        test("a list of a newer version: every page warns, by the number of entries in use").config(
            timeout = 120.seconds,
        ) {
            val identity = DualKeyIdentity.generate()
            val directory = Files.createTempDirectory("block-list-ui-foreign")
            startWiredTestServer(identity, dataDirectory = directory).also {
                runBlocking { it.blockListForTesting.put(newKey(), BlockState.BLOCK) }
                it.stop()
            }
            Files.write(
                directory.resolve(BLOCK_LIST_DIRECTORY).resolve(BLOCK_LIST_FILE),
                "LNBL".toByteArray() + byteArrayOf(2, 0, 0, 0),
            )
            val server = startWiredTestServer(identity, dataDirectory = directory)
            val web = client()
            try {
                val page = server.page(web, "block-list.html")
                web.waitUntil("loaded") { page.text("#bl-load-state") != "Loading…" }
                page.text("#bl-load-alert") shouldContain "left alone. Right now nobody is muted or blocked."
                page.text("#bl-blocked-empty") shouldNotContain "Nobody blocked"
                for (name in listOf("dm.html", "mail.html", "call.html")) {
                    val other = server.page(web, name)
                    web.waitUntil("notice on $name") { other.text("#bl-page-notice").contains("left alone") }
                }
                runBlocking { server.blockListForTesting.put(newKey(), BlockState.BLOCK) }
                val dm = server.page(web, "dm.html")
                web.waitUntil("count") { dm.text("#bl-page-notice").contains("1 key is muted or blocked for now") }
            } finally {
                web.close()
                server.stop()
            }
        }

        test("a failed read says so and disables changes; a change elsewhere arrives with the next look").config(
            timeout = 120.seconds,
        ) {
            val server = startWiredTestServer()
            val web = client()
            try {
                val key = newKey()
                runBlocking { server.blockListForTesting.put(key, BlockState.BLOCK) }
                val page = server.page(web, "block-list.html")
                web.waitUntil("loaded") { page.text("#bl-blocked-list").contains("Blocked") }
                page.ev(
                    "var realFetch = window.fetch; window.fetch = function () { " +
                        "return Promise.reject(new Error('offline')); }; window.LapisBlockList.refresh(); ''",
                )
                web.waitUntil("unknown") { page.text("#bl-load-alert") == "Mute and block state unknown. Reload." }
                page.ev("document.getElementById('bl-save').disabled") shouldBe "true"
                page.ev("document.querySelector('#bl-blocked-list button').disabled") shouldBe "true"
                page.ev("document.getElementById('bl-muted-empty').hidden") shouldBe "true"

                runBlocking { server.blockListForTesting.remove(key) }
                page.ev("window.fetch = realFetch; document.dispatchEvent(new Event('visibilitychange')); ''")
                web.waitUntil("current again") { page.text("#bl-load-alert") == "" }
                web.waitUntil("removed") { !page.text("#bl-blocked-list").contains("Blocked") }
                page.ev("document.getElementById('bl-save').disabled") shouldBe "false"
            } finally {
                web.close()
                server.stop()
            }
        }

        test("a read without an answer is unknown; a change that cannot be read back says so").config(
            timeout = 120.seconds,
        ) {
            val server = startWiredTestServer()
            val web = client()
            try {
                val page = server.page(web, "block-list.html")
                web.waitUntil("loaded") { page.text("#bl-load-state") == "Loaded" }
                page.ev(
                    "var realFetch = window.fetch; " +
                        "window.fetch = function () { return new Promise(function () {}); }; " +
                        "window.LapisBlockList.refresh(); ''",
                )
                web.waitUntil("timed out") { page.text("#bl-load-alert") == "Mute and block state unknown. Reload." }

                page.ev("window.fetch = realFetch; window.LapisBlockList.refresh(); ''")
                web.waitUntil("current again") { page.text("#bl-load-alert") == "" }
                // the change goes through, the read after it fails
                page.ev(
                    "window.fetch = function (url, options) { " +
                        "if (url === '/api/block-list') return Promise.reject(new Error('offline')); " +
                        "return realFetch(url, options); }; " +
                        "document.getElementById('bl-key').value = '${hexOfKey(newKey())}'; " +
                        "document.getElementById('bl-save').click(); ''",
                )
                web.waitUntil("unconfirmed") { page.text("#bl-status").contains("muted. State unconfirmed.") }
            } finally {
                web.close()
                server.stop()
            }
        }

        test("the timeline is split again when the listed keys change") {
            val app = static("app.js")
            app shouldContain "window.LapisBlockList.subscribe("
            app shouldContain "window.LapisBlockList.listedKeys() !== splitKeys) renderTimelinePosts(lastPosts)"
        }

        test("call page: a later call keeps an open confirmation and Enter there accepts nothing").config(
            timeout = 120.seconds,
        ) {
            val server = startWiredTestServer()
            val web = client()
            try {
                val first = newKey()
                val second = newKey()
                val page = server.page(web, "call.html")
                web.waitForBackgroundJavaScript(3_000)

                fun offer(key: Secp256k1PublicKey) =
                    page.ev(
                        "offerBlock({ peer: '${hexOfKey(key)}', peerFingerprint: '${key.fingerprint()}', " +
                            "reason: 'DECLINED' }); ''",
                    )
                offer(first)
                page.press("#call-block-offer", "Block this key…")
                offer(second)
                page.ev("document.querySelectorAll('#call-block-offer .bl-offer-line').length") shouldBe "2"
                page.ev("document.querySelector('#call-block-offer .bl-confirm-block') !== null") shouldBe "true"

                page.ev(
                    "var acted = 0; callAction = function () { acted++; }; state.callMedia = 'direct'; " +
                        "state.calls = { x: { callId: 'x', kind: 'incoming' } }; " +
                        "function enter() { document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter' })); } ''",
                )
                page.ev("document.querySelector('.bl-offer-line').focus(); enter(); acted") shouldBe "0"
                page.ev(
                    "var a = document.createElement('a'); a.href = '/block-list.html'; " +
                        "document.getElementById('bl-page-notice').appendChild(a); a.focus(); enter(); acted",
                ) shouldBe "0"
                page.ev("document.activeElement.blur(); enter(); acted") shouldBe "1"
                listOf(first, second).forEachIndexed { index, caller ->
                    page.ev(
                        "document.querySelectorAll('#call-block-offer .bl-trigger')[$index].getAttribute('aria-label')",
                    ) shouldBe "Block this key… (${caller.fingerprint()})"
                }

                page.press("#call-block-offer", "Block")
                web.waitUntil("blocked") { page.text("#call-block-offer").contains("Undo") }
                offer(newKey())
                page.ev("document.querySelector('#call-block-offer .bl-undo') !== null") shouldBe "true"
            } finally {
                web.close()
                server.stop()
            }
        }

        test("the mail actions wrap, so that the mute actions get a row of their own") {
            static("style.css") shouldContain Regex("\\.mail-actions \\{[^}]*flex-wrap: wrap; align-items: flex-start;")
        }

        test("timeline helpers: hidden posts are counted and Show them is not stored").config(timeout = 90.seconds) {
            val server = startWiredTestServer()
            val web = client()
            try {
                val muted =
                    hexOfKey(newKey().also { runBlocking { server.blockListForTesting.put(it, BlockState.MUTE) } })
                val other = hexOfKey(newKey())
                val page = server.page(web, "address-book.html")
                web.waitUntil("list") { page.ev("window.LapisBlockList.stateOf('$muted')") == "MUTE" }
                val split =
                    "window.LapisBlockList.splitHidden([{k:'$muted'},{k:'$other'}], function (p) { return p.k; }, "
                page.ev("${split}false).visible.length + ',' + ${split}false).hidden") shouldBe "1,1"
                page.ev("${split}true).visible.length + ',' + ${split}true).hidden") shouldBe "2,1"
                page.ev(
                    "var n = document.getElementById('ab-block-status'); var shown = 0; " +
                        "window.LapisBlockList.paintMutedNote(n, 2, false, function () { shown++; }); " +
                        "var t = n.textContent; n.querySelector('button').click(); " +
                        "window.LapisBlockList.paintMutedNote(n, 2, true, null); t + '|' + shown + '|' + n.textContent",
                ) shouldBe
                    "2 posts from muted or blocked keys are hidden. Show them|1|" +
                    "2 posts from muted or blocked keys are shown. Hide again"
            } finally {
                web.close()
                server.stop()
            }
        }
    })
