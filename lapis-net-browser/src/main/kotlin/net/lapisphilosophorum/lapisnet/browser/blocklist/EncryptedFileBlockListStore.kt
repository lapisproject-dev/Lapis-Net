package net.lapisphilosophorum.lapisnet.browser.blocklist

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
 * Why the list may look empty or is not saved. The names are the machine codes of `/api/block-list`; they
 * carry no path and nothing of the content.
 */
internal enum class BlockListLoadState {
    OK,

    /** A damaged file was renamed to `.unreadable*`; the list is empty and read-only until it is reset. */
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

/** The list could not be read and nothing is muted or blocked until the owner resets it. */
internal val BlockListLoadState.damaged: Boolean
    get() = this == BlockListLoadState.DAMAGED_SET_ASIDE || this == BlockListLoadState.DAMAGED_KEPT

private const val WHAT = "Block list"
private const val FILE_NAME = "block-list.bin"
private const val VERSION: Byte = 1
private val FILE_MAGIC = "LNBL".toByteArray(Charsets.US_ASCII)
private val OWNER_MAGIC = "LNBQ".toByteArray(Charsets.US_ASCII)
private val OWNER_PLAINTEXT = "block-list-owner".toByteArray(Charsets.US_ASCII)
private val FILE_AAD_SUFFIX = "block-list".toByteArray(Charsets.US_ASCII)
private val AEAD_INFO = "LapisNet:block-list:aead:v1".toByteArray(Charsets.US_ASCII)
private val HEADER_BYTES = FILE_MAGIC.size + 1 + AtRestAead.NONCE_LENGTH

/**
 * The encrypted mute and block list of one identity in [directory] (`0700`):
 *
 * ```
 * owner.bin        "LNBQ" | 1 | nonce | AES-256-GCM("block-list-owner")
 * block-list.bin "LNBL" | 1 | nonce | AES-256-GCM(plain, see BlockListFileCodec)
 * AAD of the list  "LNBL" | 1 | SHA-256(own secp256k1 public key) | "block-list"
 * key              HKDF-SHA256(own secp256k1 private key, empty salt, "LapisNet:block-list:aead:v1")
 * ```
 *
 * As long as a set-aside file exists and no new list has been written, the state stays
 * [BlockListLoadState.DAMAGED_SET_ASIDE] across restarts: a list that could not be read must not turn into an empty,
 * working one without the owner saying so ([writeEmptyAfterReset]).
 *
 * A directory of another identity, a file of a newer format and anything that is not a regular file are left alone and
 * the list is then kept in memory only. A damaged file is renamed to `.unreadable*`. A file this instance has neither
 * read nor written is never overwritten. The file is never deleted: removing the last entry writes an empty list, so
 * that the rollback detection does not report a missing file.
 *
 * Writing is synchronous; the caller serialises it. Only counts and exception class names are logged.
 */
internal class EncryptedFileBlockListStore(
    private val directory: Path,
    identity: DualKeyIdentity,
    random: SecureRandom = SecureRandom(),
) : AutoCloseable {
    sealed interface LoadResult {
        /** [setAside] = a damaged file was renamed and the list starts empty. */
        class Loaded(
            val entries: List<BlockListEntry>,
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
            val entries: List<BlockListEntry>,
        ) : FileContent
    }

    private val maxFileBytes: Int =
        FILE_MAGIC.size + 1 + AtRestAead.OVERHEAD_BYTES + BlockListFileCodec.PLAIN_HEADER_BYTES +
            BlockListLimits.MAX_ENTRIES * BlockListFileCodec.ENTRY_BYTES
    private val aead: AtRestAead
    private val ownerHash: ByteArray =
        MessageDigest.getInstance("SHA-256").digest(identity.secp256k1KeyPair.publicKey.bytes)
    private val ownerMarker: AtRestOwnerMarker
    private val file: Path get() = directory.resolve(FILE_NAME)

    private var loaded = false

    /** Set by [load]; only a later refusal to overwrite the file changes it. */
    @Volatile var loadState = BlockListLoadState.OK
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
            disable(BlockListLoadState.UNREADABLE, "could not be read (${e.javaClass.simpleName})")
        } catch (e: RuntimeException) {
            disable(BlockListLoadState.UNREADABLE, "could not be read (${e.javaClass.simpleName})")
        }
    }

    /**
     * Writes the complete list with a fresh nonce. Returns only once the data is on disk.
     *
     * @throws IOException if it could not be written; the file on disk is then unchanged.
     */
    @Synchronized
    fun write(entries: List<BlockListEntry>) {
        check(loaded) { "load() must run first" }
        check(!closed) { "the store is closed" }
        require(entries.size <= BlockListLimits.MAX_ENTRIES) { "too many entries" }
        if (!persisted || !prepareTarget()) throw IOException("$WHAT file is not ours or not usable")
        AtRestFiles.ensureOwnerOnlyDirectory(directory, WHAT)
        if (!markerPresent) writeMarker()
        val plain = BlockListFileCodec.encodePlain(entries)
        try {
            AtRestFiles.writeAtomically(file, seal(plain), WHAT)
        } finally {
            plain.fill(0)
        }
        known = true
    }

    /**
     * The owner starts a new, empty list after a damaged one. A damaged file that could not be renamed before is moved
     * aside now; the old content is never deleted.
     *
     * @throws IOException if it could not be moved or the new list could not be written; the state stays damaged.
     */
    @Synchronized
    fun writeEmptyAfterReset() {
        check(loaded) { "load() must run first" }
        check(!closed) { "the store is closed" }
        val previous = loadState
        check(previous.damaged) { "nothing to reset" }
        if (previous == BlockListLoadState.DAMAGED_KEPT) {
            if (!Files.notExists(file, LinkOption.NOFOLLOW_LINKS) && !moveAside()) {
                throw IOException("$WHAT file could not be set aside")
            }
            // nothing is at the path now: it may be written again
            blocked = false
            known = false
        }
        try {
            write(emptyList())
        } catch (e: IOException) {
            // the damaged file may be gone by now; keep reporting it until a new list is really on disk
            loadState = BlockListLoadState.DAMAGED_SET_ASIDE
            throw e
        }
        loadState = BlockListLoadState.OK
    }

    @Synchronized
    override fun close() {
        if (closed) return
        closed = true
        aead.close()
    }

    override fun toString(): String = "EncryptedFileBlockListStore(REDACTED)"

    /** The complete content of the file, with a fresh nonce. Internal so tests can craft content. */
    internal fun seal(plain: ByteArray): ByteArray = aead.seal(FILE_MAGIC, VERSION, fileAad(), plain)

    private fun loadDirectory(): LoadResult {
        if (Files.notExists(directory, LinkOption.NOFOLLOW_LINKS)) return LoadResult.Loaded(emptyList(), false)
        // throws if it can not be examined: that is UNREADABLE, not "not a directory"
        if (!Files.readAttributes(directory, BasicFileAttributes::class.java).isDirectory) {
            return disable(BlockListLoadState.FOREIGN_DIRECTORY, "directory is not a directory")
        }
        val marker = directory.resolve(AtRestOwnerMarker.FILE_NAME)
        if (!Files.notExists(marker, LinkOption.NOFOLLOW_LINKS)) {
            var readError: IOException? = null
            val own = ownerMarker.isOwn(marker) { readError = it }
            readError?.let {
                return disable(
                    BlockListLoadState.UNREADABLE,
                    "owner marker could not be read (${it.javaClass.simpleName})",
                )
            }
            if (!own) {
                return disable(
                    BlockListLoadState.FOREIGN_DIRECTORY,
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
                logger.warn { "The block list file could not be read (${e.javaClass.simpleName})" }
                FileContent.Foreign
            } catch (e: RuntimeException) {
                logger.warn { "The block list file could not be decoded (${e.javaClass.simpleName})" }
                FileContent.Invalid
            }
        return when (content) {
            FileContent.Missing ->
                if (hasSetAsideFile()) {
                    loadState = BlockListLoadState.DAMAGED_SET_ASIDE
                    LoadResult.Loaded(emptyList(), true)
                } else {
                    LoadResult.Loaded(emptyList(), false)
                }
            FileContent.Foreign -> {
                blocked = true
                loadState =
                    if (readFailed) BlockListLoadState.UNREADABLE else BlockListLoadState.FOREIGN_FILE
                logger.warn { "The block list file is not usable and left alone; changes are kept in memory only" }
                LoadResult.NotPersisted
            }
            FileContent.Invalid ->
                if (moveAside()) {
                    logger.warn { "A damaged block list file was set aside" }
                    loadState = BlockListLoadState.DAMAGED_SET_ASIDE
                    LoadResult.Loaded(emptyList(), true)
                } else {
                    blocked = true
                    loadState = BlockListLoadState.DAMAGED_KEPT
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

    /** Whether a damaged list of an earlier run was set aside and nothing has replaced it since. */
    private fun hasSetAsideFile(): Boolean =
        Files.newDirectoryStream(directory, "$FILE_NAME.unreadable*").use { it.iterator().hasNext() }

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
            FileContent.Valid(BlockListFileCodec.decodePlain(plain))
        } catch (_: MalformedBlockListException) {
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
    private fun overwriteRefusal(): BlockListLoadState? {
        if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
            // an unexaminable path is not "something else than a file"
            return if (Files.exists(file, LinkOption.NOFOLLOW_LINKS)) {
                BlockListLoadState.FOREIGN_FILE
            } else {
                BlockListLoadState.UNREADABLE
            }
        }
        if (known) return null
        return try {
            when (readFile()) {
                FileContent.Missing -> null
                FileContent.Foreign -> BlockListLoadState.FOREIGN_FILE
                FileContent.Invalid -> if (moveAside()) null else BlockListLoadState.DAMAGED_KEPT
                is FileContent.Valid -> if (moveAside()) null else BlockListLoadState.FOREIGN_FILE
            }
        } catch (e: IOException) {
            logger.warn { "The block list file could not be read (${e.javaClass.simpleName})" }
            BlockListLoadState.UNREADABLE
        }
    }

    private fun moveAside(): Boolean =
        AtRestFiles.moveAside(file) {
            logger.warn { "The block list file could not be set aside (${it.javaClass.simpleName})" }
        }

    private fun disable(
        state: BlockListLoadState,
        what: String,
    ): LoadResult {
        disabled = true
        loadState = state
        logger.warn { "The block list $what; changes are kept in memory only" }
        return LoadResult.NotPersisted
    }

    private fun fileAad(): ByteArray = FILE_MAGIC + byteArrayOf(VERSION) + ownerHash + FILE_AAD_SUFFIX

    private fun writeMarker() {
        AtRestFiles.ensureOwnerOnlyDirectory(directory, WHAT)
        ownerMarker.write(directory, WHAT)
        markerPresent = true
    }
}
