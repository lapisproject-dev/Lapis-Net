package net.lapisphilosophorum.lapisnet.storage.atrest

import io.github.oshai.kotlinlogging.KotlinLogging
import io.ipfs.cid.Cid
import io.ipfs.multihash.Multihash
import net.lapisphilosophorum.lapisnet.core.fs.OwnerOnlyFiles
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.storage.NabuStorageException
import org.peergos.blockstore.Blockstore
import org.peergos.blockstore.FileBlockstore
import org.peergos.blockstore.metadatadb.BlockMetadata
import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Optional
import java.util.concurrent.CompletableFuture
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.locks.ReentrantLock

private val logger = KotlinLogging.logger {}

private val FILE_MAGIC = "LNBK".toByteArray(Charsets.US_ASCII)
private val OWNER_MAGIC = "LNBO".toByteArray(Charsets.US_ASCII)
private const val FILE_VERSION: Byte = 1
private const val HEADER_BYTES = 4 + 1 + AtRestAead.NONCE_LENGTH
private const val LOCK_STRIPES = 64
private const val BLOCKS_DIRECTORY = "blocks"
private const val BLOCK_SUFFIX = ".data"
private const val TEMPORARY_SUFFIX = ".tmp"
private const val MAX_STALE_TEMPORARY_FILES = 1024
private const val SHA256_BYTES = 32
private const val GCM_TAG_BYTES = 16

/** A block file longer than the limit: never read in full. */
private class OversizedBlockFileException : IOException("block file too large")

/** Which of the two blockstores of a node: separate key, AAD tag and owner marker. */
enum class BlockstoreKind(
    internal val tag: Byte,
    internal val slug: String,
) {
    SERVED(1, "blockstore"),
    UNSERVED(2, "blockstore-private"),
}

/** What [EncryptedFileBlockstore.migrateLegacy] found. */
enum class MigrationOutcome { ALREADY_ENCRYPTED, MIGRATED, UNREADABLE, GONE, FAILED }

/**
 * A Nabu [Blockstore] that keeps the same file layout as [FileBlockstore] (`blocks/<shard>/<key>.data`, the key being
 * derived from the CID) but writes AES-256-GCM ciphertext into the files. The CID is always computed over the PLAINTEXT, and
 * [get] returns the plaintext, so Bitswap, the DHT engine and every caller see exactly the wire bytes they always saw:
 *
 * ```
 * <root>/blocks/<shard>/<key>.data  "LNBK" | 1 | nonce(12) | AES-256-GCM(block) + tag(16)
 *   AAD = "LNBK" | 1 | kind(1) | SHA-256(own secp256k1 public key) | multihash bytes of the CID
 *   key = HKDF-SHA256(identity secp256k1 private key, empty salt, "LapisNet:<kind.slug>:aead:v1")
 * <root>/blocks-owner.bin           "LNBO" | 1 | nonce(12) | AES-256-GCM("<slug>-owner") + tag(16)
 * ```
 *
 * The AAD binds a file to its CID: a file copied onto the path of another block does not authenticate, and neither
 * does a file moved between the served and the unserved store (different key and kind). It does not bind the block
 * to a message; the envelope binds the body CID and the body binds its attachments' CIDs.
 *
 * **Legacy plaintext.** Files written by Nabu's own [FileBlockstore] are recognised by their hash (SHA-256 of the file
 * equals the multihash digest, which ciphertext can never do) and are served as before; they are rewritten as
 * ciphertext when they are read ([onLegacyRead]), when the same block is put again and by [BlockstoreLegacyMigration].
 *
 * A file that does not authenticate is renamed to `.unreadable*` on the first [get], so that [has] stops claiming a
 * block that Bitswap could not deliver. Only counters and exception class names are logged, never CIDs or paths.
 * Not protected: whoever holds the disk and the identity key reads everything; file names (derived from the CID), sizes and
 * times stay visible.
 */
class EncryptedFileBlockstore internal constructor(
    root: Path,
    private val kind: BlockstoreKind,
    identity: DualKeyIdentity,
    private val random: SecureRandom = SecureRandom(),
    private val maxBlockBytes: Int = MAX_BLOCK_FILE_BYTES,
) : Blockstore,
    AutoCloseable {
    /**
     * Nabu's `FileBlockstore` creates `blocks/` with the process umask; creating it first as 0700 (with every missing
     * parent) keeps the whole tree owner-only from the start.
     */
    private val blocksRoot: Path = OwnerOnlyFiles.createDirectories(root.resolve(BLOCKS_DIRECTORY))

    /** Used for path computation, [refs] and nothing else: never its `put` or `get`. */
    private val layout = FileBlockstore(root)
    private val aead: AtRestAead
    private val ownerHash: ByteArray =
        MessageDigest.getInstance("SHA-256").digest(identity.secp256k1KeyPair.publicKey.bytes)
    private val aadPrefix: ByteArray = FILE_MAGIC + byteArrayOf(FILE_VERSION, kind.tag) + ownerHash
    private val locks = Array(LOCK_STRIPES) { ReentrantLock() }
    private val closed = AtomicBoolean(false)

    /** Blocks that were read as legacy plaintext, blocks that did not authenticate, blocks rewritten (tests, status). */
    internal val legacyReads = AtomicLong()
    internal val unreadable = AtomicLong()
    internal val migrated = AtomicLong()

    /** Told (never blocking) about every legacy block that [get] served, so that it can be rewritten. */
    @Volatile internal var onLegacyRead: ((Cid) -> Unit)? = null

    init {
        require(maxBlockBytes > 0) { "maxBlockBytes must be positive" }
        val ikm = identity.secp256k1KeyPair.privateKey.bytes
        try {
            aead =
                AtRestAead(AtRestKeys.hkdf(ikm, "LapisNet:${kind.slug}:aead:v1".toByteArray(Charsets.US_ASCII)), random)
        } finally {
            ikm.fill(0)
        }
        try {
            checkOwner(root)
            removeStaleTemporaryFiles()
        } catch (e: Throwable) {
            aead.close()
            throw e
        }
    }

    private fun checkOwner(root: Path) {
        val marker =
            AtRestOwnerMarker(
                OWNER_MAGIC,
                "${kind.slug}-owner".toByteArray(Charsets.US_ASCII),
                ownerHash,
                aead,
                OWNER_MARKER_FILE,
            )
        val file = root.resolve(OWNER_MARKER_FILE)
        if (Files.exists(file, LinkOption.NOFOLLOW_LINKS)) {
            if (!marker.isOwn(file)) throw NabuStorageException("blockstore belongs to another identity")
            return
        }
        try {
            marker.write(root, "blockstore owner marker")
        } catch (e: IOException) {
            throw NabuStorageException("blockstore owner marker could not be written (${e.javaClass.simpleName})")
        }
    }

    /** What a crash between the temporary file and the rename left behind. Bounded, at start only. */
    private fun removeStaleTemporaryFiles() {
        try {
            Files.walk(blocksRoot).use { paths ->
                paths
                    .filter { it.fileName.toString().endsWith(TEMPORARY_SUFFIX) }
                    .limit(MAX_STALE_TEMPORARY_FILES.toLong())
                    .forEach { runCatching { Files.deleteIfExists(it) } }
            }
        } catch (e: IOException) {
            logger.warn { "stale temporary blockstore files could not be listed (${e.javaClass.simpleName})" }
        }
    }

    override fun has(cid: Cid): CompletableFuture<Boolean> = guarded { isRegularFile(fileOf(cid)) }

    /** Like Nabu's store: the file name carries the codec, so the same multihash is looked up under each of them. */
    override fun hasAny(h: Multihash): CompletableFuture<Boolean> =
        guarded {
            listOf(Cid.Codec.DagCbor, Cid.Codec.Raw, Cid.Codec.DagProtobuf).any {
                isRegularFile(fileOf(Cid(1, it, h.type, h.hash)))
            }
        }

    override fun get(cid: Cid): CompletableFuture<Optional<ByteArray>> =
        guarded {
            val file = fileOf(cid)
            withLock(cid) { readLocked(cid, file) }
        }

    override fun put(
        block: ByteArray,
        codec: Cid.Codec,
    ): CompletableFuture<Cid> =
        guarded {
            val cid = Cid(1, codec, Multihash.Type.sha2_256, sha256(block))
            val file = fileOf(cid)
            withLock(cid) {
                if (!isOwnCiphertext(cid, file)) write(cid, file, block)
            }
            cid
        }

    override fun rm(cid: Cid): CompletableFuture<Boolean> =
        guarded { withLock(cid) { Files.deleteIfExists(fileOf(cid)) } }

    override fun refs(useBlockstore: Boolean): CompletableFuture<List<Cid>> = layout.refs(useBlockstore)

    override fun bloomAdd(cid: Cid): CompletableFuture<Boolean> = CompletableFuture.completedFuture(false)

    override fun getBlockMetadata(cid: Cid): CompletableFuture<BlockMetadata> =
        throw IllegalStateException("Unsupported operation!")

    /** Rewrites a legacy plaintext block as ciphertext. Called by [BlockstoreLegacyMigration]. */
    internal fun migrateLegacy(cid: Cid): MigrationOutcome {
        if (closed.get()) return MigrationOutcome.FAILED
        return try {
            withLock(cid) {
                val file = fileOf(cid)
                val raw = readRaw(file)
                when {
                    raw == null -> MigrationOutcome.GONE
                    isLegacy(cid, raw) -> {
                        write(cid, file, raw)
                        migrated.incrementAndGet()
                        MigrationOutcome.MIGRATED
                    }
                    open(cid, raw) != null -> MigrationOutcome.ALREADY_ENCRYPTED
                    else -> MigrationOutcome.UNREADABLE
                }
            }
        } catch (_: NoSuchFileException) {
            MigrationOutcome.GONE
        } catch (_: IOException) {
            MigrationOutcome.FAILED
        } catch (_: RuntimeException) {
            MigrationOutcome.FAILED
        }
    }

    /** Size of the file of [cid] in bytes, 0 if there is none (the cost of migrating it). */
    internal fun fileSize(cid: Cid): Long =
        try {
            Files.size(fileOf(cid))
        } catch (_: IOException) {
            0L
        }

    override fun close() {
        if (closed.compareAndSet(false, true)) aead.close()
    }

    override fun toString(): String = "EncryptedFileBlockstore(REDACTED)"

    private fun readLocked(
        cid: Cid,
        file: Path,
    ): Optional<ByteArray> {
        val raw =
            try {
                readRaw(file)
            } catch (_: NoSuchFileException) {
                null
            } catch (e: IOException) {
                unreadable.incrementAndGet()
                logger.warn { "a block file could not be read (${e.javaClass.simpleName})" }
                return Optional.empty()
            } ?: return Optional.empty()
        // Legacy plaintext first: ciphertext cannot hash to its own multihash, so the two can never be confused
        if (isLegacy(cid, raw)) {
            legacyReads.incrementAndGet()
            onLegacyRead?.let { runCatching { it(cid) } }
            return Optional.of(raw)
        }
        if (raw.size > FILE_MAGIC.size && raw.startsWith(FILE_MAGIC) && raw[FILE_MAGIC.size] != FILE_VERSION) {
            // a newer format: not ours to touch, and not ours to serve
            unreadable.incrementAndGet()
            return Optional.empty()
        }
        val plain = open(cid, raw)
        if (plain == null) {
            unreadable.incrementAndGet()
            logger.warn { "a block file does not authenticate and was set aside" }
            AtRestFiles.moveAside(
                file,
            ) { logger.warn { "a block file could not be set aside (${it.javaClass.simpleName})" } }
            return Optional.empty()
        }
        return Optional.of(plain)
    }

    /** The file content for [cid], or `null` if there is no regular file; never follows a symbolic link. */
    private fun readRaw(file: Path): ByteArray? {
        val attributes = Files.readAttributes(file, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
        if (!attributes.isRegularFile) return null
        return AtRestFiles.readBounded(file, maxBlockBytes) ?: throw OversizedBlockFileException()
    }

    private fun open(
        cid: Cid,
        raw: ByteArray,
    ): ByteArray? {
        if (raw.size < HEADER_BYTES + GCM_TAG_BYTES) return null
        if (!raw.startsWith(FILE_MAGIC) || raw[FILE_MAGIC.size] != FILE_VERSION) return null
        val plain = aead.open(raw, HEADER_BYTES, aad(cid)) ?: return null
        // defence in depth: a block that does not hash to its CID is never served
        return plain.takeIf { hashMatches(cid, it) }
    }

    private fun isOwnCiphertext(
        cid: Cid,
        file: Path,
    ): Boolean {
        val raw =
            try {
                readRaw(file)
            } catch (_: IOException) {
                null
            } ?: return false
        return open(cid, raw) != null
    }

    private fun write(
        cid: Cid,
        file: Path,
        block: ByteArray,
    ) {
        val sealed = aead.seal(FILE_MAGIC, FILE_VERSION, aad(cid), block)
        file.parent?.let { AtRestFiles.ensureOwnerOnlyDirectory(it, "blockstore shard") }
        val suffix = ByteArray(8).also(random::nextBytes).joinToString("") { "%02x".format(it) }
        AtRestFiles.writeAtomically(
            file,
            sealed,
            "blockstore block",
            file.resolveSibling("${file.fileName}.$suffix$TEMPORARY_SUFFIX"),
        )
    }

    private fun aad(cid: Cid): ByteArray = aadPrefix + cid.bareMultihash().toBytes()

    private fun fileOf(cid: Cid): Path = blocksRoot.resolve(layout.getFilePath(cid))

    private fun isRegularFile(file: Path): Boolean = Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)

    private fun isLegacy(
        cid: Cid,
        raw: ByteArray,
    ): Boolean = cid.type == Multihash.Type.sha2_256 && hashMatches(cid, raw)

    private fun hashMatches(
        cid: Cid,
        bytes: ByteArray,
    ): Boolean =
        cid.type == Multihash.Type.sha2_256 &&
            cid.hash.size == SHA256_BYTES &&
            MessageDigest.isEqual(sha256(bytes), cid.hash)

    private fun <T> withLock(
        cid: Cid,
        block: () -> T,
    ): T {
        val lock = locks[(cid.hash.lastOrNull()?.toInt() ?: 0) and (LOCK_STRIPES - 1)]
        lock.lock()
        try {
            return block()
        } finally {
            lock.unlock()
        }
    }

    private fun <T> guarded(block: () -> T): CompletableFuture<T> =
        try {
            check(!closed.get()) { "the store is closed" }
            CompletableFuture.completedFuture(block())
        } catch (e: IOException) {
            CompletableFuture.failedFuture(IOException("blockstore operation failed (${e.javaClass.simpleName})"))
        } catch (e: RuntimeException) {
            CompletableFuture.failedFuture(
                IllegalStateException("blockstore operation failed (${e.javaClass.simpleName})"),
            )
        }

    companion object {
        const val OWNER_MARKER_FILE: String = "blocks-owner.bin"

        /** The largest file read: well above anything a mail or DM attachment can legitimately produce. */
        const val MAX_BLOCK_FILE_BYTES: Int = 64 * 1024 * 1024 + 4096

        private fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

        private fun ByteArray.startsWith(prefix: ByteArray): Boolean =
            size >= prefix.size && prefix.indices.all { this[it] == prefix[it] }
    }
}
