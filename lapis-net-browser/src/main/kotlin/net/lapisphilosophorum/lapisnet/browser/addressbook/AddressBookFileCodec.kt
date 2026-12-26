package net.lapisphilosophorum.lapisnet.browser.addressbook

import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction

/** An address book plaintext is invalid. The message never contains a name, note or key. */
internal class MalformedAddressBookException(
    message: String,
) : Exception(message)

/**
 * The plaintext of `address-book.bin` of [EncryptedFileAddressBookStore], big-endian:
 * ```
 * version(u8)=1 | count(u16) | count * [ key(33) | nameLen(u8) | name | noteLen(u16) | note ]
 * ```
 */
internal object AddressBookFileCodec {
    private const val VERSION: Byte = 1
    private const val KEY_BYTES = 33
    private const val MAX_NAME_BYTES = 4 * AddressBookValidation.MAX_NAME_CODEPOINTS
    private const val MAX_NOTE_BYTES = 4 * AddressBookValidation.MAX_NOTE_CODEPOINTS
    const val PLAIN_HEADER_BYTES = 1 + 2
    const val MAX_ENTRY_BYTES = KEY_BYTES + 1 + MAX_NAME_BYTES + 2 + MAX_NOTE_BYTES

    fun encodePlain(entries: List<AddressBookEntry>): ByteArray {
        val encoded = entries.map { Triple(it.publicKey.bytes, it.name.toByteArray(), it.note.toByteArray()) }
        val size = PLAIN_HEADER_BYTES + encoded.sumOf { it.first.size + 1 + it.second.size + 2 + it.third.size }
        val buffer = ByteBuffer.allocate(size)
        buffer.put(VERSION).putShort(entries.size.toShort())
        for ((key, name, note) in encoded) {
            buffer.put(key)
            buffer.put(name.size.toByte()).put(name)
            buffer.putShort(note.size.toShort()).put(note)
        }
        return buffer.array()
    }

    /**
     * Strict: any deviation is an error and nothing is taken over partially. Names and notes must pass the current
     * validation and already be in their normalised form.
     *
     * @throws MalformedAddressBookException if anything is off.
     */
    fun decodePlain(plain: ByteArray): List<AddressBookEntry> {
        val buffer = ByteBuffer.wrap(plain)
        if (buffer.remaining() < PLAIN_HEADER_BYTES) malformed("truncated header")
        if (buffer.get() != VERSION) malformed("unknown version")
        val count = buffer.getShort().toInt() and 0xFFFF
        if (count > AddressBookValidation.MAX_ENTRIES) malformed("invalid count")
        val seen = HashSet<Secp256k1PublicKey>()
        val result = ArrayList<AddressBookEntry>(count)
        repeat(count) {
            val keyBytes = buffer.take(KEY_BYTES)
            val key =
                try {
                    Secp256k1PublicKey(keyBytes)
                } catch (_: IllegalArgumentException) {
                    malformed("invalid key")
                }
            if (!seen.add(key)) malformed("duplicate key")
            if (!buffer.hasRemaining()) malformed("truncated entry")
            val name = utf8(buffer.take(buffer.get().toInt() and 0xFF, MAX_NAME_BYTES))
            if (buffer.remaining() < 2) malformed("truncated entry")
            val note = utf8(buffer.take(buffer.getShort().toInt() and 0xFFFF, MAX_NOTE_BYTES))
            requireNormalised(name, AddressBookValidation.normalizeName(name))
            requireNormalised(note, AddressBookValidation.normalizeNote(note))
            result += AddressBookEntry(key, name, note)
        }
        if (buffer.hasRemaining()) malformed("trailing bytes")
        return result
    }

    private fun ByteBuffer.take(
        length: Int,
        max: Int = length,
    ): ByteArray {
        if (length > max || length > remaining()) malformed("invalid length")
        return ByteArray(length).also { get(it) }
    }

    private fun utf8(bytes: ByteArray): String =
        try {
            Charsets.UTF_8
                .newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes))
                .toString()
        } catch (_: CharacterCodingException) {
            malformed("invalid text")
        }

    private fun requireNormalised(
        stored: String,
        result: AddressBookValidation.Result,
    ) {
        if ((result as? AddressBookValidation.Result.Ok)?.value != stored) malformed("invalid text")
    }

    private fun malformed(message: String): Nothing = throw MalformedAddressBookException(message)
}
