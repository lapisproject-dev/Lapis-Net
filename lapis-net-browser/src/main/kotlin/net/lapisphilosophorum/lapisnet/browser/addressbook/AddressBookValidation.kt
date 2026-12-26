package net.lapisphilosophorum.lapisnet.browser.addressbook

import java.text.Normalizer

/** Why a change of the address book was refused. The names are the machine codes of the HTTP API. */
enum class AddressBookError {
    INVALID_KEY,
    OWN_KEY,
    NAME_EMPTY,
    NAME_TOO_LONG,
    NOTE_TOO_LONG,
    FORBIDDEN_CHARACTER,
    NAME_LOOKS_LIKE_FINGERPRINT,
}

/** Rules for names and notes. Pure: no IO, no state. */
internal object AddressBookValidation {
    const val MAX_ENTRIES = 1000
    const val MAX_NAME_CODEPOINTS = 40
    const val MAX_NOTE_CODEPOINTS = 500
    const val MAX_NOTE_LINES = 20
    const val MAX_BODY_BYTES = 4096

    private const val HEX_RUN = 8
    private const val MIN_DIGITS = 2

    /**
     * Quotation marks and their look-alikes. The UI shows a name in quotation marks next to the fingerprint; a name
     * that contains one could fake the closing mark and a fingerprint after it.
     */
    private val QUOTES: Set<Int> =
        setOf(
            0x0022,
            0x00AB,
            0x00BB,
            0x02BA,
            0x02DD,
            0x02EE,
            0x201C,
            0x201D,
            0x201E,
            0x201F,
            0x2033,
            0x2036,
            0x2039,
            0x203A,
            0x3003,
            0x301D,
            0x301E,
            0x301F,
            0xFF02,
            0x2760,
            0x2E42,
        ) + (0x275B..0x275E) + (0x1F676..0x1F678)

    /** Normal in Hebrew abbreviations between two letters, a look-alike of a quotation mark everywhere else. */
    private const val GERSHAYIM = 0x05F4
    private val HEBREW_LETTERS = (0x05D0..0x05EA) + (0x05EF..0x05F2)

    /** Single ones are part of names (O'Brien); two in a row read as a quotation mark. */
    private val APOSTROPHES: Set<Int> =
        setOf(
            0x0027,
            0x0060,
            0x00B4,
            0x02B9,
            0x02BC,
            0x05F3,
            0x2018,
            0x2019,
            0x201A,
            0x201B,
            0x2032,
            0x2035,
            0xFF07,
        )

    /** Characters that render as nothing although their category is not a format character. */
    private val INVISIBLE: Set<Int> =
        setOf(0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x2800, 0x3164, 0xFFA0) + (0x180B..0x180F)

    private val HEX_RUN_PATTERN = Regex("[0-9a-f]{$HEX_RUN,}")
    private val HEX_LOOKALIKES = mapOf('\u0430' to 'a', '\u0435' to 'e', '\u0441' to 'c')

    sealed interface Result {
        class Ok(
            val value: String,
        ) : Result

        class Rejected(
            val code: AddressBookError,
        ) : Result
    }

    /** NFC, forbidden characters, trimmed with single spaces, 1..40 codepoints, not fingerprint-like. */
    fun normalizeName(raw: String): Result {
        val composed = Normalizer.normalize(raw, Normalizer.Form.NFC)
        if (
            composed.codePoints().anyMatch { isForbidden(it) || it in QUOTES } ||
            composed.zipWithNext().any { (a, b) -> a.code in APOSTROPHES && b.code in APOSTROPHES } ||
            hasStrayGershayim(composed)
        ) {
            return Result.Rejected(AddressBookError.FORBIDDEN_CHARACTER)
        }
        // the only white space that can be left is U+0020
        val name = composed.trim(' ').replace(Regex(" {2,}"), " ")
        val length = name.codePointCount(0, name.length)
        return when {
            length == 0 -> Result.Rejected(AddressBookError.NAME_EMPTY)
            length > MAX_NAME_CODEPOINTS -> Result.Rejected(AddressBookError.NAME_TOO_LONG)
            looksLikeFingerprint(name) -> Result.Rejected(AddressBookError.NAME_LOOKS_LIKE_FINGERPRINT)
            else -> Result.Ok(name)
        }
    }

    /** Whether a gershayim stands anywhere but between two Hebrew letters (points after the first one are fine). */
    private fun hasStrayGershayim(text: String): Boolean =
        text.indices.any { index ->
            text[index].code == GERSHAYIM &&
                !(
                    text
                        .substring(0, index)
                        .trimEnd { isMark(it) }
                        .lastOrNull()
                        ?.code in HEBREW_LETTERS &&
                        text.getOrNull(index + 1)?.code in HEBREW_LETTERS
                )
        }

    private fun isMark(char: Char): Boolean = char.category == CharCategory.NON_SPACING_MARK

    /** NFC, LF as the only line break, at most 500 codepoints and 20 lines; only the end is trimmed. */
    fun normalizeNote(raw: String): Result {
        val composed = Normalizer.normalize(raw, Normalizer.Form.NFC)
        if (composed.codePoints().anyMatch { it != '\n'.code && isForbidden(it) }) {
            return Result.Rejected(AddressBookError.FORBIDDEN_CHARACTER)
        }
        val note = composed.trimEnd(' ', '\n')
        val tooLong =
            note.codePointCount(0, note.length) > MAX_NOTE_CODEPOINTS || note.count { it == '\n' } >= MAX_NOTE_LINES
        return if (tooLong) Result.Rejected(AddressBookError.NOTE_TOO_LONG) else Result.Ok(note)
    }

    private fun isForbidden(codePoint: Int): Boolean =
        when (Character.getType(codePoint).toByte()) {
            Character.CONTROL,
            Character.FORMAT,
            Character.PRIVATE_USE,
            Character.SURROGATE,
            Character.UNASSIGNED,
            Character.LINE_SEPARATOR,
            Character.PARAGRAPH_SEPARATOR,
            -> true
            Character.SPACE_SEPARATOR -> codePoint != ' '.code
            else -> codePoint in INVISIBLE
        }

    /**
     * A run of at least 8 hex characters, or one that appears once everything but letters and digits is removed and
     * then holds at least 2 digits ("9f8e 7d6c"). Real names like "Ada Dee" or "Abbe Decade" pass.
     */
    private fun looksLikeFingerprint(name: String): Boolean {
        val folded =
            Normalizer
                .normalize(name, Normalizer.Form.NFKC)
                .lowercase()
                .map { HEX_LOOKALIKES[it] ?: it }
                .joinToString("")
        if (HEX_RUN_PATTERN.containsMatchIn(folded)) return true
        val joined = folded.filter { it.isLetterOrDigit() }
        return HEX_RUN_PATTERN.findAll(joined).any { match -> match.value.count { it.isDigit() } >= MIN_DIGITS }
    }
}
