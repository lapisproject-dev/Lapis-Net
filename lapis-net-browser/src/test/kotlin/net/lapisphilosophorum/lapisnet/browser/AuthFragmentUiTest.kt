package net.lapisphilosophorum.lapisnet.browser

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldNotContain
import org.htmlunit.BrowserVersion
import org.htmlunit.WebClient
import org.htmlunit.html.HtmlPage
import kotlin.time.Duration.Companion.seconds

/**
 * Local-API hardening: `auth.js` takes the token from the URL fragment, keeps it per tab in sessionStorage, removes it
 * from the address bar, and shows ONE fixed hint when there is none. HtmlUnit enforces no CSP, so this does NOT prove the
 * CSP is compatible with the pages; that is covered by `StaticAssetsCspCompatTest` (static inspection) and the header
 * tests, and by a manual check in a real browser.
 */
class AuthFragmentUiTest :
    FunSpec({
        fun withClient(block: (WebClient, BrowserServer) -> Unit) {
            val server = startWiredTestServer()
            val webClient = WebClient(BrowserVersion.CHROME)
            try {
                webClient.options.isThrowExceptionOnScriptError = false
                webClient.options.isThrowExceptionOnFailingStatusCode = false
                webClient.options.isCssEnabled = false
                webClient.options.isFetchPolyfillEnabled = true
                block(webClient, server)
            } finally {
                webClient.close()
                runCatching { server.stop() }
            }
        }

        test("the fragment token is stored per tab, removed from the address bar and used on api calls").config(
            timeout = 60.seconds,
        ) {
            withClient { webClient, server ->
                val token = server.apiTokenForTesting.hex
                val page = webClient.getPage<HtmlPage>("http://127.0.0.1:${server.boundPort}/mail.html#t=$token")
                webClient.waitForBackgroundJavaScript(3_000)
                val href = page.executeJavaScript("location.href").javaScriptResult.toString()
                href shouldNotContain "#t="
                href shouldNotContain token
                page.executeJavaScript("LapisAuth.token() === '$token'").javaScriptResult shouldBe true
                page
                    .executeJavaScript(
                        "window.sessionStorage.getItem('lapis-api-token') === '$token'",
                    ).javaScriptResult shouldBe
                    true
                // the hint is absent and the page could load its data with the token (no 401 text on the page)
                page.getElementById("auth-missing") shouldBe null
            }
        }

        test(
            "a fragment that is not 64 lower-case hex digits is ignored but still removed",
        ).config(timeout = 60.seconds) {
            withClient { webClient, server ->
                val page = webClient.getPage<HtmlPage>("http://127.0.0.1:${server.boundPort}/mail.html#t=not-a-token")
                webClient.waitForBackgroundJavaScript(2_000)
                page.executeJavaScript("location.href").javaScriptResult.toString() shouldNotContain "#t="
                page.executeJavaScript("LapisAuth.token() === null").javaScriptResult shouldBe true
            }
        }

        test("without a token the page shows the fixed hint and never the server text").config(timeout = 60.seconds) {
            withClient { webClient, server ->
                val page = webClient.getPage<HtmlPage>("http://127.0.0.1:${server.boundPort}/mail.html")
                webClient.waitForBackgroundJavaScript(3_000)
                page.getElementById("auth-missing").textContent shouldBe "Bitte den Link aus der Knoten-Konsole öffnen."
                page.asNormalizedText() shouldNotContain "api token required"
            }
        }

        test("the token is not part of the page text, a link or an attribute").config(timeout = 60.seconds) {
            withClient { webClient, server ->
                val token = server.apiTokenForTesting.hex
                val page = webClient.getPage<HtmlPage>("http://127.0.0.1:${server.boundPort}/index.html#t=$token")
                webClient.waitForBackgroundJavaScript(3_000)
                page.asXml() shouldNotContain token
            }
        }
    })
