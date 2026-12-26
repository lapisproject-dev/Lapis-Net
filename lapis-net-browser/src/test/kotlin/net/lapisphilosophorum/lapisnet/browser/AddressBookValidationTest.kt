package net.lapisphilosophorum.lapisnet.browser

import io.kotest.assertions.withClue
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import net.lapisphilosophorum.lapisnet.browser.addressbook.AddressBookError
import net.lapisphilosophorum.lapisnet.browser.addressbook.AddressBookValidation
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity

private fun name(raw: String): Any =
    when (val result = AddressBookValidation.normalizeName(raw)) {
        is AddressBookValidation.Result.Ok -> result.value
        is AddressBookValidation.Result.Rejected -> result.code
    }

private fun note(raw: String): Any =
    when (val result = AddressBookValidation.normalizeNote(raw)) {
        is AddressBookValidation.Result.Ok -> result.value
        is AddressBookValidation.Result.Rejected -> result.code
    }

private fun cp(codePoint: Int): String = String(Character.toChars(codePoint))

/** One of every forbidden class: Cc, Cf (all bidi controls, zero width, BOM), Co, Cn, Cs, Zl, Zp, Zs, invisibles. */
private val FORBIDDEN: List<Int> =
    listOf(0x00, 0x09, 0x1B, 0x7F, 0x85) +
        (0x202A..0x202E) + (0x2066..0x2069) + (0x200B..0x200F) +
        listOf(0xFEFF, 0x200D, 0xAD, 0xE000, 0x0378, 0xFFFF, 0xD800, 0x2028, 0x2029, 0x00A0, 0x3000, 0x2009) +
        listOf(0x034F, 0x3164, 0x115F, 0xFFA0, 0x2800)

class AddressBookValidationTest :
    FunSpec({
        test("every forbidden character class is refused in a name and in a note") {
            for (codePoint in FORBIDDEN) {
                withClue("U+" + Integer.toHexString(codePoint)) {
                    name("ab" + cp(codePoint) + "cd") shouldBe AddressBookError.FORBIDDEN_CHARACTER
                    note("ab" + cp(codePoint) + "cd") shouldBe AddressBookError.FORBIDDEN_CHARACTER
                }
            }
        }

        test("LF is allowed in a note only; CR and CRLF are refused") {
            note("one\ntwo") shouldBe "one\ntwo"
            name("one\ntwo") shouldBe AddressBookError.FORBIDDEN_CHARACTER
            note("one\r\ntwo") shouldBe AddressBookError.FORBIDDEN_CHARACTER
            note("one\rtwo") shouldBe AddressBookError.FORBIDDEN_CHARACTER
        }

        test("names are NFC, trimmed and have single spaces; a note is only trimmed at the end") {
            name("Jose\u0301") shouldBe "Jos\u00e9"
            name("  Ada    Lovelace  ") shouldBe "Ada Lovelace"
            name("   ") shouldBe AddressBookError.NAME_EMPTY
            name("") shouldBe AddressBookError.NAME_EMPTY
            note("  indented  \n\n  ") shouldBe "  indented"
        }

        test("limits count codepoints: 40 and 41 of a name, 500 and 501 and 20 and 21 lines of a note") {
            val astral = cp(0x1F600)
            name(astral.repeat(40)) shouldBe astral.repeat(40)
            name(astral.repeat(41)) shouldBe AddressBookError.NAME_TOO_LONG
            note(astral.repeat(500)) shouldBe astral.repeat(500)
            note(astral.repeat(501)) shouldBe AddressBookError.NOTE_TOO_LONG
            val twenty = List(20) { "x" }.joinToString("\n")
            note(twenty) shouldBe twenty
            note("$twenty\nx") shouldBe AddressBookError.NOTE_TOO_LONG
        }

        test("names that look like a fingerprint are refused, real names are not") {
            for (value in listOf(
                "9f8e7d6c5b4a3210",
                "9f8e 7d6c",
                "9f8e\u20267d6c",
                "9f8e.7d6c:5b4a-3210",
                "Max 9f8e7d6c",
                "Max 9f8e 7d6c",
                "Cafe 1984",
                "deadbeef",
                "\uff19\uff46\uff18\uff45\uff17\uff44\uff16\uff43",
                "9f8\u04357d6\u0441",
            )) {
                withClue(value) { name(value) shouldBe AddressBookError.NAME_LOOKS_LIKE_FINGERPRINT }
            }
            for (value in listOf("Ada Dee", "Bea Abbe", "Abba12", "Abbe Decade", "Bob 2", "R2D2", "Cafe 84")) {
                withClue(value) { name(value) shouldBe value }
            }
        }

        test("quotation marks are refused in a name, apostrophes are not, a note may quote") {
            for (quote in "\u201c\u201d\"\u201e\u201f\u00ab\u00bb\u2039\u203a\uff02\u2033") {
                withClue(quote.code.toString(16)) {
                    name("Alice$quote 9f") shouldBe AddressBookError.FORBIDDEN_CHARACTER
                }
            }
            name("O'Brien") shouldBe "O'Brien"
            note("she said \u201cno\u201d") shouldBe "she said \u201cno\u201d"
        }

        test("further quotation look-alikes and two apostrophes in a row are refused") {
            for (quote in listOf(0x05F4, 0x275B, 0x275C, 0x275D, 0x275E, 0x2760)) {
                withClue(quote.toString(16)) {
                    name("Alice" + cp(quote) + " x") shouldBe AddressBookError.FORBIDDEN_CHARACTER
                }
            }
            for (pair in listOf(
                "''",
                "\u2019\u2019",
                "\u2018\u2018",
                "'\u2019",
                "\u2032\u2032",
                "``",
                "\u05f3\u05f3",
            )) {
                withClue(pair) { name("${pair}Alice$pair") shouldBe AddressBookError.FORBIDDEN_CHARACTER }
            }
            for (value in listOf("O'Brien", "d\u2019Artagnan", "'Ace' O'Hara")) {
                withClue(value) { name(value) shouldBe value }
            }
            note("two '' in a note") shouldBe "two '' in a note"
        }

        test("gershayim is allowed between two Hebrew letters only") {
            val doctor = "\u05d3\u05f4\u05e8"
            name(doctor) shouldBe doctor
            name("\u05e8\u05de\u05d1\u05f4\u05dd Cohen") shouldBe "\u05e8\u05de\u05d1\u05f4\u05dd Cohen"
            // a vowel point between the letter and the mark
            name("\u05d3\u05b8\u05f4\u05e8") shouldBe "\u05d3\u05b8\u05f4\u05e8"
            for (value in listOf(
                "\u05f4\u05d3\u05e8",
                "\u05d3\u05e8\u05f4",
                "\u05d3\u05f4 \u05e8",
                "\u05d3\u05f4\u05f4\u05e8",
                "a\u05f4\u05e8",
                "\u05d3\u05f4a",
            )) {
                withClue(value) { name(value) shouldBe AddressBookError.FORBIDDEN_CHARACTER }
            }
        }

        test("further quotation marks, also outside the basic plane, are refused") {
            for (quote in listOf(0x2E42, 0x1F676, 0x1F677, 0x1F678)) {
                withClue(quote.toString(16)) {
                    name("Alice" + cp(quote) + " x") shouldBe AddressBookError.FORBIDDEN_CHARACTER
                }
            }
            name("Alice " + cp(0x1F600)) shouldBe "Alice " + cp(0x1F600)
        }

        test("the own key and an invalid key are refused") {
            val own = DualKeyIdentity.generate().secp256k1KeyPair.publicKey
            val service =
                net.lapisphilosophorum.lapisnet.browser.addressbook
                    .AddressBookService(own, null)
            val outcome = kotlinx.coroutines.runBlocking { service.put(own, "me", "", false) }
            (outcome as net.lapisphilosophorum.lapisnet.browser.addressbook.PutOutcome.Rejected).code shouldBe
                AddressBookError.OWN_KEY
            parseHexPublicKeyOrNull("zz".repeat(33)) shouldBe null
            parseHexPublicKeyOrNull("02" + "00".repeat(31)) shouldBe null
        }
    })
