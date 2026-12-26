package net.lapisphilosophorum.lapisnet.browser.addressbook

import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
import java.text.Normalizer
import java.util.Locale

/**
 * A small, deliberately incomplete look-alike check: it warns about the obvious cases, it does not prove that two names
 * can be told apart. The fingerprint next to every name is what identifies a key.
 */
internal object AddressBookSimilarity {
    private val LOOKALIKES: Map<Int, Int> =
        mapOf(
            0x0430 to 'a'.code, // Cyrillic a
            0x0435 to 'e'.code, // Cyrillic ie
            0x043E to 'o'.code, // Cyrillic o
            0x0440 to 'p'.code, // Cyrillic er
            0x0441 to 'c'.code, // Cyrillic es
            0x0445 to 'x'.code, // Cyrillic ha
            0x03BF to 'o'.code, // Greek omicron
            0x03B9 to 'i'.code, // Greek iota
            '0'.code to 'o'.code,
            '1'.code to 'l'.code,
        )

    private val IGNORED_SCRIPTS =
        setOf(Character.UnicodeScript.COMMON, Character.UnicodeScript.INHERITED, Character.UnicodeScript.UNKNOWN)

    /**
     * NFKC, upper then lower case (the JDK has no full case folding, this approximates it), only letters and digits,
     * then the look-alike table. A name without any letter or digit keeps its folded form, so that two different
     * symbol names do not collide in the empty string.
     */
    fun skeleton(name: String): String {
        val folded =
            Normalizer
                .normalize(name, Normalizer.Form.NFKC)
                .uppercase(Locale.ROOT)
                .lowercase(Locale.ROOT)
        val result = StringBuilder()
        folded.codePoints().forEach { codePoint ->
            if (Character.isLetterOrDigit(codePoint)) result.appendCodePoint(LOOKALIKES[codePoint] ?: codePoint)
        }
        return if (result.isEmpty()) folded else result.toString()
    }

    fun isMixedScript(name: String): Boolean =
        name
            .codePoints()
            .mapToObj { Character.UnicodeScript.of(it) }
            .filter { it !in IGNORED_SCRIPTS }
            .distinct()
            .count() > 1

    /** The keys of all OTHER entries whose name has the same skeleton as [name]. */
    fun similarKeys(
        name: String,
        key: Secp256k1PublicKey,
        entries: Collection<AddressBookEntry>,
    ): List<Secp256k1PublicKey> {
        val wanted = skeleton(name)
        return entries.filter { it.publicKey != key && skeleton(it.name) == wanted }.map { it.publicKey }
    }
}
