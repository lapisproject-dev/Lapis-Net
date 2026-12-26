package net.lapisphilosophorum.lapisnet.browser.addressbook

import io.github.oshai.kotlinlogging.KotlinLogging
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.storage.atrest.AtRestAead
import net.lapisphilosophorum.lapisnet.storage.atrest.AtRestFiles
import net.lapisphilosophorum.lapisnet.storage.atrest.AtRestKeys
import net.lapisphilosophorum.lapisnet.storage.atrest.AtRestOwnerMarker
import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes
import java.security.MessageDigest
import java.security.SecureRandom

private val logger = KotlinLogging.logger {}

/**
 * Why the book may look empty or is not saved. The names are the machine codes of `/api/address-book/status`; they
 * carry no path and nothing of the content.
 */
internal enum class AddressBookLoadState {
    OK,

    /** A damaged file was renamed to `.unreadable*`; the book started empty. */
    DAMAGED_SET_ASIDE,

    /** The file is damaged but could not be renamed; it is left in place. */
    DAMAGED_KEPT,

    /** The file has a newer format, is not a regular file or could not be moved out of the way; left alone. */
    FOREIGN_FILE,

    /** The owner file is of another identity, a newer format or damaged, or this is no directory; left alone. */
    FOREIGN_DIRECTORY,

    /** The directory or file could not be read. */
    UNREADABLE,
}

private const val WHAT = "Address book"
private const val FILE_NAME = "address-book.bin"
private const val VERSION: Byte = 1
private val FILE_MAGIC = "LNAB".toByteArray(Charsets.US_ASCII)
private val OWNER_MAGIC = "LNAQ".toByteArray(Charsets.US_ASCII)
private val OWNER_PLAINTEXT = "address-book-owner".toByteArray(Charsets.US_ASCII)
private val FILE_AAD_SUFFIX = "address-book".toByteArray(Charsets.US_ASCII)
private val AEAD_INFO = "LapisNet:address-book:aead:v1".toByteArray(Charsets.US_ASCII)
private val HEADER_BYTES = FILE_MAGIC.size + 1 + AtRestAead.NONCE_LENGTH

/**
 * The encrypted address book of one identity in [directory] (`0700`):
 *
 * ```
 * owner.bin        "LNAQ" | 1 | nonce | AES-256-GCM("address-book-owner")
 * address-book.bin "LNAB" | 1 | nonce | AES-256-GCM(plain, see AddressBookFileCodec)
 * AAD of the book  "LNAB" | 1 | SHA-256(own secp256k1 public key) | "address-book"
 * key              HKDF-SHA256(own secp256k1 private key, empty salt, "LapisNet:address-book:aead:v1")
 * ```
 *
 * A directory of another identity, a file of a newer format and anything that is not a regular file are left alone and
 * the book is then kept in memory only. A damaged file is renamed to `.unreadable*`. A file this instance has neither
 * read nor written is never overwritten. The file is never deleted: removing the last entry writes an empty list, so
 * that the rollback detection does not report a missing file.
 *
 * Writing is synchronous; the caller serialises it. Only counts and exception class names are logged.
 */
internal class EncryptedFileAddressBookStore(
    private val directory: Path,
    identity: DualKeyIdentity,
    random: SecureRandom = SecureRandom(),
) : AutoCloseable {
    sealed interface LoadResult {
        /** [setAside] = a damaged file was renamed and the book starts empty. */
        class Loaded(
            val entries: List<AddressBookEntry>,
            val setAside: Boolean,
        ) : LoadResult

        /** The directory or file is not ours (or unreadable): nothing is loaded and nothing will be written. */
        data object NotPersisted : LoadResult
    }

    private sealed interface FileContent {
        data object Missing : FileContent

        data object Invalid : FileContent

        data object Foreign : FileContent

        class Valid(
            val entries: List<AddressBookEntry>,
        ) : FileContent
    }

    private val maxFileBytes: Int =
        FILE_MAGIC.size + 1 + AtRestAead.OVERHEAD_BYTES + AddressBookFileCodec.PLAIN_HEADER_BYTES +
            AddressBookValidation.MAX_ENTRIES * AddressBookFileCodec.MAX_ENTRY_BYTES
    private val aead: AtRestAead
    private val ownerHash: ByteArray =
        MessageDigest.getInstance("SHA-256").digest(identity.secp256k1KeyPair.publicKey.bytes)
    private val ownerMarker: AtRestOwnerMarker
    private val file: Path get() = directory.resolve(FILE_NAME)

    private var loaded = false

    /** Set by [load]; only a later refusal to overwrite the file changes it. */
    @Volatile var loadState = AddressBookLoadState.OK
        private set

    @Volatile private var disabled = false

    @Volatile private var blocked = false

    @Volatile private var closed = false
    private var markerPresent = false

    /** The file was read or written by this instance, so it may be overwritten. */
    private var known = false

    /** `false` once it is clear that changes cannot reach the disk. */
    val persisted: Boolean get() = !disabled && !blocked && !closed

    init {
        val ikm = identity.secp256k1KeyPair.privateKey.bytes
        try {
            aead = AtRestAead(AtRestKeys.hkdf(ikm, AEAD_INFO), random)
        } finally {
            ikm.fill(0)
        }
        ownerMarker = AtRestOwnerMarker(OWNER_MAGIC, OWNER_PLAINTEXT, ownerHash, aead)
    }

    /** Reads the directory. Never throws because of what is in it. Call once. */
    @Synchronized
    fun load(): LoadResult {
        check(!loaded) { "load() was already called" }
        check(!closed) { "the store is closed" }
        loaded = true
        return try {
            loadDirectory()
        } catch (e: IOException) {
            disable(AddressBookLoadState.UNREADABLE, "could not be read (${e.javaClass.simpleName})")
        } catch (e: RuntimeException) {
            disable(AddressBookLoadState.UNREADABLE, "could not be read (${e.javaClass.simpleName})")
        }
    }

    /**
     * Writes the complete book with a fresh nonce. Returns only once the data is on disk.
     *
     * @throws IOException if it could not be written; the file on disk is then unchanged.
     */
    @Synchronized
    fun write(entries: List<AddressBookEntry>) {
        check(loaded) { "load() must run first" }
        check(!closed) { "the store is closed" }
        require(entries.size <= AddressBookValidation.MAX_ENTRIES) { "too many entries" }
        if (!persisted || !prepareTarget()) throw IOException("$WHAT file is not ours or not usable")
        AtRestFiles.ensureOwnerOnlyDirectory(directory, WHAT)
        if (!markerPresent) writeMarker()
        val plain = AddressBookFileCodec.encodePlain(entries)
        try {
            AtRestFiles.writeAtomically(file, seal(plain), WHAT)
        } finally {
            plain.fill(0)
        }
        known = true
    }

    @Synchronized
    override fun close() {
        if (closed) return
        closed = true
        aead.close()
    }

    override fun toString(): String = "EncryptedFileAddressBookStore(REDACTED)"

    /** The complete content of the file, with a fresh nonce. Internal so tests can craft content. */
    internal fun seal(plain: ByteArray): ByteArray = aead.seal(FILE_MAGIC, VERSION, fileAad(), plain)

    private fun loadDirectory(): LoadResult {
        if (Files.notExists(directory, LinkOption.NOFOLLOW_LINKS)) return LoadResult.Loaded(emptyList(), false)
        // throws if it can not be examined: that is UNREADABLE, not "not a directory"
        if (!Files.readAttributes(directory, BasicFileAttributes::class.java).isDirectory) {
            return disable(AddressBookLoadState.FOREIGN_DIRECTORY, "directory is not a directory")
        }
        val marker = directory.resolve(AtRestOwnerMarker.FILE_NAME)
        if (!Files.notExists(marker, LinkOption.NOFOLLOW_LINKS)) {
            var readError: IOException? = null
            val own = ownerMarker.isOwn(marker) { readError = it }
            readError?.let {
                return disable(
                    AddressBookLoadState.UNREADABLE,
                    "owner marker could not be read (${it.javaClass.simpleName})",
                )
            }
            if (!own) {
                return disable(
                    AddressBookLoadState.FOREIGN_DIRECTORY,
                    "belongs to another identity or format and is left alone",
                )
            }
            markerPresent = true
        }
        runCatching { Files.deleteIfExists(directory.resolve("$FILE_NAME.tmp")) }

        var readFailed = false
        val content =
            try {
                readFile()
            } catch (e: IOException) {
                readFailed = true
                logger.warn { "The address book file could not be read (${e.javaClass.simpleName})" }
                FileContent.Foreign
            } catch (e: RuntimeException) {
                logger.warn { "The address book file could not be decoded (${e.javaClass.simpleName})" }
                FileContent.Invalid
            }
        return when (content) {
            FileContent.Missing -> LoadResult.Loaded(emptyList(), false)
            FileContent.Foreign -> {
                blocked = true
                loadState =
                    if (readFailed) AddressBookLoadState.UNREADABLE else AddressBookLoadState.FOREIGN_FILE
                logger.warn { "The address book file is not usable and left alone; changes are kept in memory only" }
                LoadResult.NotPersisted
            }
            FileContent.Invalid ->
                if (moveAside()) {
                    logger.warn { "A damaged address book file was set aside" }
                    loadState = AddressBookLoadState.DAMAGED_SET_ASIDE
                    LoadResult.Loaded(emptyList(), true)
                } else {
                    blocked = true
                    loadState = AddressBookLoadState.DAMAGED_KEPT
                    LoadResult.NotPersisted
                }
            is FileContent.Valid -> {
                known = true
                if (!markerPresent) {
                    try {
                        writeMarker()
                    } catch (e: IOException) {
                        logger.warn { "$WHAT owner marker could not be written (${e.javaClass.simpleName})" }
                    }
                }
                LoadResult.Loaded(content.entries, false)
            }
        }
    }

    private fun readFile(): FileContent {
        val attributes =
            try {
                Files.readAttributes(file, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
            } catch (_: NoSuchFileException) {
                return FileContent.Missing
            }
        if (!attributes.isRegularFile) return FileContent.Foreign
        if (attributes.size() > maxFileBytes) return FileContent.Invalid
        val bytes = AtRestFiles.readBounded(file, maxFileBytes) ?: return FileContent.Invalid
        if (bytes.size <= FILE_MAGIC.size || !FILE_MAGIC.indices.all { bytes[it] == FILE_MAGIC[it] }) {
            return FileContent.Invalid
        }
        val version = bytes[FILE_MAGIC.size].toInt() and 0xFF
        if (version > VERSION) return FileContent.Foreign
        if (version != VERSION.toInt()) return FileContent.Invalid
        val plain = aead.open(bytes, HEADER_BYTES, fileAad()) ?: return FileContent.Invalid
        return try {
            FileContent.Valid(AddressBookFileCodec.decodePlain(plain))
        } catch (_: MalformedAddressBookException) {
            FileContent.Invalid
        } finally {
            plain.fill(0)
        }
    }

    /** Whether the file may be (over)written; one that was never examined is moved out of the way first. */
    private fun prepareTarget(): Boolean {
        if (Files.notExists(file, LinkOption.NOFOLLOW_LINKS)) return true
        val refusal = overwriteRefusal() ?: return true
        blocked = true
        loadState = refusal
        return false
    }

    /** `null` if the existing file may be overwritten, otherwise why it is left alone. */
    private fun overwriteRefusal(): AddressBookLoadState? {
        if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
            // an unexaminable path is not "something else than a file"
            return if (Files.exists(file, LinkOption.NOFOLLOW_LINKS)) {
                AddressBookLoadState.FOREIGN_FILE
            } else {
                AddressBookLoadState.UNREADABLE
            }
        }
        if (known) return null
        return try {
            when (readFile()) {
                FileContent.Missing -> null
                FileContent.Foreign -> AddressBookLoadState.FOREIGN_FILE
                FileContent.Invalid -> if (moveAside()) null else AddressBookLoadState.DAMAGED_KEPT
                is FileContent.Valid -> if (moveAside()) null else AddressBookLoadState.FOREIGN_FILE
            }
        } catch (e: IOException) {
            logger.warn { "The address book file could not be read (${e.javaClass.simpleName})" }
            AddressBookLoadState.UNREADABLE
        }
    }

    private fun moveAside(): Boolean =
        AtRestFiles.moveAside(file) {
            logger.warn { "The address book file could not be set aside (${it.javaClass.simpleName})" }
        }

    private fun disable(
        state: AddressBookLoadState,
        what: String,
    ): LoadResult {
        disabled = true
        loadState = state
        logger.warn { "The address book $what; changes are kept in memory only" }
        return LoadResult.NotPersisted
    }

    private fun fileAad(): ByteArray = FILE_MAGIC + byteArrayOf(VERSION) + ownerHash + FILE_AAD_SUFFIX

    private fun writeMarker() {
        AtRestFiles.ensureOwnerOnlyDirectory(directory, WHAT)
        ownerMarker.write(directory, WHAT)
        markerPresent = true
    }
}
