package net.lapisphilosophorum.lapisnet.browser

import io.kotest.assertions.withClue
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import java.io.File

/**
 * Local-API hardening: the page CSP (`script-src 'self'; style-src 'self'`) is only enforced by a real browser, which
 * these tests do not run (HtmlUnit enforces no CSP). They pin by static inspection that nothing the CSP forbids is in
 * the shipped files, and that every request goes through `LapisAuth.apiFetch`.
 */
class StaticAssetsCspCompatTest :
    FunSpec({
        val dir =
            File(
                Thread
                    .currentThread()
                    .contextClassLoader
                    .getResource("static")!!
                    .toURI(),
            )
        val html = dir.listFiles()!!.filter { it.name.endsWith(".html") }
        val js = dir.listFiles()!!.filter { it.name.endsWith(".js") }

        fun String.withoutLineComments(): String =
            lines()
                .filterNot { line ->
                    line.trimStart().let {
                        it.startsWith("//") ||
                            it.startsWith("/*") ||
                            it.startsWith("*")
                    }
                }.joinToString("\n")

        test("the HTML pages have no inline style, inline script, event handler attribute or javascript: url") {
            html.isEmpty() shouldBe false
            for (file in html) {
                val text = file.readText()
                withClue(file.name) {
                    Regex("<style", RegexOption.IGNORE_CASE).containsMatchIn(text) shouldBe false
                    Regex("<script(?![^>]*\\bsrc=)", RegexOption.IGNORE_CASE).containsMatchIn(text) shouldBe false
                    Regex("\\son[a-z]+\\s*=", RegexOption.IGNORE_CASE).containsMatchIn(text) shouldBe false
                    Regex("\\sstyle\\s*=", RegexOption.IGNORE_CASE).containsMatchIn(text) shouldBe false
                    text.contains("javascript:") shouldBe false
                }
            }
        }

        test(
            "the scripts use no eval, no Function constructor, no string timers, no inline style attribute, no data: url",
        ) {
            for (file in js) {
                val text = file.readText().withoutLineComments()
                withClue(file.name) {
                    Regex("\\beval\\s*\\(").containsMatchIn(text) shouldBe false
                    Regex("new\\s+Function\\b").containsMatchIn(text) shouldBe false
                    Regex("set(Timeout|Interval)\\s*\\(\\s*[\"'`]").containsMatchIn(text) shouldBe false
                    Regex("setAttribute\\(\\s*[\"']style[\"']").containsMatchIn(text) shouldBe false
                    text.contains("data:") shouldBe false
                    text.contains("innerHTML") shouldBe false
                }
            }
        }

        test("every page loads /auth.js before its own script") {
            for (file in html) {
                val text = file.readText()
                val scripts = Regex("<script src=\"([^\"]+)\"").findAll(text).map { it.groupValues[1] }.toList()
                withClue(file.name) {
                    scripts.first() shouldBe "/auth.js"
                    scripts[1] shouldBe "/addressbook.js"
                    scripts.size shouldBe 3
                }
            }
        }

        test("no script except auth.js calls fetch() directly: every request carries the API token") {
            for (file in js.filter { it.name != "auth.js" }) {
                val text = file.readText().withoutLineComments()
                withClue(file.name) { Regex("(?<![\\w.])fetch\\s*\\(").containsMatchIn(text) shouldBe false }
            }
        }

        test("the token never reaches the DOM, a URL or the console: auth.js has no console call and no innerHTML") {
            val text = File(dir, "auth.js").readText().withoutLineComments()
            text.contains("console.") shouldBe false
            text.contains("innerHTML") shouldBe false
            text.contains("alert(") shouldBe false
        }
    })
