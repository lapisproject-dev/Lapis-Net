package net.lapisphilosophorum.lapisnet.browser

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import java.io.File

/**
 * Local-API hardening: pins the token comparison. A timing test would be flaky and is deliberately NOT written; the
 * constant-time property is pinned structurally (decode, then `MessageDigest.isEqual`, never `==` on the strings).
 */
class ConstantTimeTokenEqualsTest :
    FunSpec({
        val expected = ByteArray(32) { (it * 7 + 3).toByte() }
        val hex = expected.joinToString("") { "%02x".format(it) }

        test("the exact token matches") { constantTimeTokenEquals(expected, hex) shouldBe true }

        test("one flipped bit at the first and at the last position does not match") {
            val first = (hex[0].digitToInt(16) xor 1).toString(16) + hex.substring(1)
            val last = hex.dropLast(1) + (hex.last().digitToInt(16) xor 1).toString(16)
            constantTimeTokenEquals(expected, first) shouldBe false
            constantTimeTokenEquals(expected, last) shouldBe false
        }

        test("null, empty, odd length, wrong length and non-hex do not match") {
            constantTimeTokenEquals(expected, null) shouldBe false
            constantTimeTokenEquals(expected, "") shouldBe false
            constantTimeTokenEquals(expected, hex.dropLast(1)) shouldBe false
            constantTimeTokenEquals(expected, hex + "0") shouldBe false
            constantTimeTokenEquals(expected, hex + "00") shouldBe false
            constantTimeTokenEquals(expected, "g" + hex.drop(1)) shouldBe false
            constantTimeTokenEquals(expected, "é".repeat(64)) shouldBe false
        }

        test(
            "upper-case hex is the same token (the decoded bytes are compared) - pinned by CallSessionTokenTest as well",
        ) {
            constantTimeTokenEquals(expected, hex.uppercase()) shouldBe true
        }

        test("CallSessionToken.matches delegates to the helper and the helper compares with MessageDigest.isEqual") {
            val token = CallSessionToken.generate()
            token.matches(token.hex) shouldBe true
            token.matches(null) shouldBe false
            val dir = File("src/main/kotlin/net/lapisphilosophorum/lapisnet/browser")
            val guard = File(dir, "ApiAccessGuard.kt").readText()
            val tokenSource = File(dir, "CallSessionToken.kt").readText()
            guard.contains("MessageDigest.isEqual") shouldBe true
            tokenSource.contains("constantTimeTokenEquals(bytes, candidateHex)") shouldBe true
            tokenSource.contains("candidateHex ==") shouldBe false
        }
    })
