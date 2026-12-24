package net.lapisphilosophorum.lapisnet.storage.atrest

import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes

private const val MAX_MARKER_BYTES = 64
private const val VERSION: Byte = 1

/**
 * `owner.bin` of a store directory: [plaintext] sealed under the owner's key with
 * `AAD = magic | 1 | ownerHash`. A directory whose marker does not open belongs to somebody else.
 */
class AtRestOwnerMarker(
    private val magic: ByteArray,
    private val plaintext: ByteArray,
    ownerHash: ByteArray,
    private val aead: AtRestAead,
    /** Name of the marker file inside the directory; defaults to [FILE_NAME]. */
    private val fileName: String = FILE_NAME,
) {
    private val aad = magic + byteArrayOf(VERSION) + ownerHash

    /** Whether [marker] is a marker of this owner; [onError] is told when it could not be read. */
    fun isOwn(
        marker: Path,
        onError: (IOException) -> Unit = {},
    ): Boolean =
        try {
            val attributes =
                Files.readAttributes(marker, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
            val bytes = if (attributes.isRegularFile) AtRestFiles.readBounded(marker, MAX_MARKER_BYTES) else null
            bytes != null &&
                bytes.size > magic.size &&
                magic.indices.all { bytes[it] == magic[it] } &&
                bytes[magic.size] == VERSION &&
                aead.open(bytes, magic.size + 1 + AtRestAead.NONCE_LENGTH, aad)?.contentEquals(plaintext) == true
        } catch (e: IOException) {
            onError(e)
            false
        }

    /** Writes the marker into the existing directory [dir]. */
    fun write(
        dir: Path,
        what: String,
    ) {
        AtRestFiles.writeAtomically(dir.resolve(fileName), aead.seal(magic, VERSION, aad, plaintext), what)
    }

    companion object {
        const val FILE_NAME: String = "owner.bin"
    }
}
