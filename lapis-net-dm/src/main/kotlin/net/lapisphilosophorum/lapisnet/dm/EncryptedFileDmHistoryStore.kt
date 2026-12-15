package net.lapisphilosophorum.lapisnet.dm

import io.github.oshai.kotlinlogging.KotlinLogging
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.HKDFParameters
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.PosixFilePermissions
import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Duration
import java.util.PriorityQueue
import java.util.concurrent.Callable
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutionException
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

private val logger = KotlinLogging.logger {}

/**
 * How many bytes per second [EncryptedFileDmHistoryStore] may rewrite. Every change rewrites the whole
 * conversation file, so without a limit a sender with many free identities could turn a few small messages into
 * gigabytes of fsynced writes. Conversations this node has sent something in ("engaged") and all others
 * ("unsolicited") have separate budgets, so strangers cannot delay the former. Each budget may be overdrawn by
 * one file and saves up at most its burst.
 */
data class DmHistoryWriteBudget(
    val engagedBytesPerSecond: Long = 2L * 1024 * 1024,
    val engagedBurstBytes: Long = 64L * 1024 * 1024,
    val unsolicitedBytesPerSecond: Long = 256L * 1024,
    val unsolicitedBurstBytes: Long = 16L * 1024 * 1024,
) {
    init {
        require(engagedBytesPerSecond > 0 && unsolicitedBytesPerSecond > 0) { "write rates must be positive" }
        require(engagedBurstBytes > 0 && unsolicitedBurstBytes > 0) { "write bursts must be positive" }
    }
}

/** A small file costs an fsync too, so no write is charged less than this. */
internal const val MIN_WRITE_COST = 16L * 1024
private const val NANOS_PER_SECOND = 1e9

private val FILE_MAGIC = "LNDH".toByteArray(Charsets.US_ASCII)
private val OWNER_MAGIC = "LNDO".toByteArray(Charsets.US_ASCII)
private val OWNER_PLAINTEXT = "dm-history-owner".toByteArray(Charsets.US_ASCII)
private const val VERSION: Byte = 1
private const val NONCE_BYTES = 12
private const val GCM_TAG_BYTES = 16
private const val HEADER_BYTES = 4 + 1 + NONCE_BYTES
private const val KEY_BYTES = 32
private const val MAX_OWNER_BYTES = 64
private const val MAX_ASIDE_SLOTS = 8
private const val MAX_STALE_TEMPORARY_FILES = 64
private const val SCAN_HEADROOM = 64L
private const val OWNER_FILE = "owner.bin"
private const val FILE_SUFFIX = ".dmh"
private val FILE_NAME = Regex("^[0-9a-f]{64}\\.dmh$")
private val TEMPORARY_NAME = Regex("^[0-9a-f]{64}\\.dmh\\.tmp$")
private val AEAD_INFO = "LapisNet:dm-history:aead:v1".toByteArray(Charsets.US_ASCII)
private val NAME_TAG_INFO = "LapisNet:dm-history:name-tag:v1".toByteArray(Charsets.US_ASCII)
private val NAME_TAG_DOMAIN = "LapisNet:dm-history-tag:v1".toByteArray(Charsets.US_ASCII)
private val MAX_RETRY_DELAY = Duration.ofMinutes(5)
private val DEFAULT_CLOSE_TIMEOUT = Duration.ofSeconds(10)

/**
 * The conversation history of [DmStore] on disk, encrypted and authenticated, one file per peer:
 *
 * ```
 * <directory>/            0700
 *   owner.bin             "LNDO" | 1 | nonce(12) | AES-256-GCM("dm-history-owner") + tag(16)
 *                         AAD = "LNDO" | 1 | SHA-256(own secp256k1 public key)
 *   <nameTag hex>.dmh     "LNDH" | 1 | nonce(12) | AES-256-GCM(plaintext, see DmHistoryFileCodec) + tag(16)
 *                         AAD = "LNDH" | 1 | SHA-256(own secp256k1 public key) | nameTag(32)
 * AES key = HKDF-SHA256(identity secp256k1 private key, salt empty, "LapisNet:dm-history:aead:v1")
 * tag key = HKDF-SHA256(same ikm, salt empty, "LapisNet:dm-history:name-tag:v1")
 * nameTag = HMAC-SHA256(tag key, "LapisNet:dm-history-tag:v1" | peer compressed secp256k1 key)
 * ```
 *
 * A peer only ever rewrites its own file; the only way one peer removes another's is the LRU cap on the number
 * of conversations, exactly as in memory. A file that cannot be read is never overwritten: a damaged one is
 * renamed to `.unreadable*`, one of a newer format or one that is no regular file stays where it is (that
 * conversation is then kept in memory only). A directory whose `owner.bin` belongs to another identity is not
 * touched at all.
 *
 * Changes are written in batches by one daemon thread, [flushDelay] after the first change, so a crash can lose
 * that much. Rewrites are limited by [writeBudget]: what exceeds it stays pending and is written in the order it
 * became dirty, so under a flood the unsolicited conversations (and only those) can lose considerably more.
 * [close] writes what is pending, engaged conversations first, within its timeout. Deleting a file or restoring an old copy is not detected,
 * and whoever holds the disk and the identity key can read everything.
 *
 * Only counts and exception class names are logged: never content, keys, tags, peer keys or paths.
 */
class EncryptedFileDmHistoryStore(
    private val directory: Path,
    identity: DualKeyIdentity,
    private val maxHistoryPerPeer: Int = DmStore.MAX_HISTORY_PER_PEER,
    private val maxTrackedPeers: Int = DmStore.MAX_TRACKED_PEERS,
    maxHistoryBytesPerPeer: Long = DmStore.MAX_HISTORY_BYTES_PER_PEER,
    private val flushDelay: Duration = Duration.ofSeconds(5),
    private val random: SecureRandom = SecureRandom(),
    executor: ScheduledExecutorService? = null,
    private val writeBudget: DmHistoryWriteBudget = DmHistoryWriteBudget(),
) : DmHistorySink,
    AutoCloseable {
    sealed interface LoadResult {
        /**
         * [histories] is one list per peer, oldest first. [setAside] damaged files were renamed, [foreign] ones
         * were left alone, [dropped] ones exceeded the conversation cap and were deleted.
         */
        class Loaded(
            val histories: List<List<DmHistoryEntry>>,
            val setAside: Int,
            val foreign: Int,
            val dropped: Int,
        ) : LoadResult

        /** The directory is not ours (or unreadable): nothing is loaded and nothing will be written. */
        data object ForeignDirectory : LoadResult
    }

    private sealed interface FileContent {
        data object Missing : FileContent

        data object Invalid : FileContent

        data object Foreign : FileContent

        class Valid(
            val history: DecodedPeerHistory,
        ) : FileContent
    }

    private class Candidate(
        val name: String,
        val history: DecodedPeerHistory,
    ) {
        val lastEpochSecond = history.entries.last().epochSecond
    }

    private val maxFileBytes: Int

    private val executor: ScheduledExecutorService

    /** Guards the keys against being zeroised while the writer uses them. */
    private val keyLock = Any()
    private var keysZeroed = false
    private val aeadKey: ByteArray
    private val tagKey: ByteArray
    private val ownerHash: ByteArray =
        MessageDigest.getInstance("SHA-256").digest(identity.secp256k1KeyPair.publicKey.bytes)

    private var loaded = false

    @Volatile private var store: DmStore? = null

    @Volatile private var disabled = false

    @Volatile private var markerPresent = false

    @Volatile private var closed = false
    private val closeLock = Any()

    /** Names of files that were read or written by this instance. */
    private val known: MutableSet<String> = ConcurrentHashMap.newKeySet()

    /** Names that must never be written or deleted in this run. */
    private val blocked: MutableSet<String> = ConcurrentHashMap.newKeySet()

    /** In the order the peers became dirty. Guarded by itself; never held while calling anything else. */
    private val dirty = LinkedHashSet<Secp256k1PublicKey>()
    private val failed: MutableSet<Secp256k1PublicKey> = ConcurrentHashMap.newKeySet()
    private val flushScheduled = AtomicBoolean(false)
    private val retryScheduled = AtomicBoolean(false)

    /** Only touched on the writer thread. */
    private var retryDelay: Duration = flushDelay

    /** A token bucket; only touched on the writer thread. */
    private inner class Bucket(
        private val bytesPerSecond: Long,
        private val burst: Long,
    ) {
        private var tokens = burst.toDouble()
        private var refilledAt: Long? = null

        fun tryTake(cost: Long): Boolean {
            val now = nanoTime()
            refilledAt?.let {
                val gained = (now - it).coerceAtLeast(0) / NANOS_PER_SECOND * bytesPerSecond
                tokens = minOf(burst.toDouble(), tokens + gained)
            }
            refilledAt = now
            // a file larger than the burst passes once the bucket is full
            if (tokens < minOf(cost, burst)) return false
            tokens -= cost
            return true
        }
    }

    private val engagedBucket = Bucket(writeBudget.engagedBytesPerSecond, writeBudget.engagedBurstBytes)
    private val unsolicitedBucket = Bucket(writeBudget.unsolicitedBytesPerSecond, writeBudget.unsolicitedBurstBytes)

    /** Test seam: the clock of the write budget. */
    @Volatile internal var nanoTime: () -> Long = System::nanoTime

    internal val writes = AtomicLong()
    internal val setAside = AtomicLong()
    internal val writeFailures = AtomicLong()

    /** Test seam: runs on the writer before every write of a conversation file. */
    @Volatile internal var writeHook: (() -> Unit)? = null

    init {
        require(maxHistoryPerPeer in 1..0xFFFF) { "maxHistoryPerPeer must be in 1..65535" }
        require(maxTrackedPeers >= 1) { "maxTrackedPeers must be positive" }
        require(maxHistoryBytesPerPeer in 1..Int.MAX_VALUE / 2) { "maxHistoryBytesPerPeer is out of range" }
        require(!flushDelay.isNegative && !flushDelay.isZero) { "flushDelay must be positive" }
        maxFileBytes =
            HEADER_BYTES + GCM_TAG_BYTES + DmHistoryFileCodec.PLAIN_HEADER_BYTES +
            maxHistoryBytesPerPeer.toInt() + DmHistoryFileCodec.MAX_ENTRY_BYTES
        val ikm = identity.secp256k1KeyPair.privateKey.bytes
        try {
            aeadKey = hkdf(ikm, AEAD_INFO)
            tagKey = hkdf(ikm, NAME_TAG_INFO)
        } finally {
            ikm.fill(0)
        }
        this.executor = executor ?: newWriter()
    }

    /**
     * Reads the directory. Never throws because of what is in it. Call once, before [bind]; the caller hands the
     * histories to [DmStore.restore].
     */
    @Synchronized
    fun load(): LoadResult {
        check(!loaded) { "load() was already called" }
        check(!closed) { "the store is closed" }
        loaded = true
        return try {
            loadDirectory()
        } catch (e: IOException) {
            disable(e)
        } catch (e: RuntimeException) {
            disable(e)
        }
    }

    /** Starts persisting the changes of [store]. */
    fun bind(store: DmStore) {
        check(loaded) { "load() must run first" }
        check(this.store == null) { "already bound" }
        this.store = store
        store.attachSink(this)
    }

    override fun markDirty(peer: Secp256k1PublicKey) {
        if (closed || disabled) return
        synchronized(dirty) { dirty.add(peer) }
        scheduleFlush()
    }

    private fun scheduleFlush() {
        if (closed || !flushScheduled.compareAndSet(false, true)) return
        try {
            executor.schedule(
                Runnable {
                    flushScheduled.set(false)
                    flushWithinBudget()
                },
                flushDelay.toNanos(),
                TimeUnit.NANOSECONDS,
            )
        } catch (_: RejectedExecutionException) {
            flushScheduled.set(false)
        }
    }

    // a flush looks at the current state, so a removal is just another change
    override fun markRemoved(peer: Secp256k1PublicKey) = markDirty(peer)

    /** Test seam: runs one regular, budget-limited flush now and waits for it. */
    internal fun flushCycleNow() {
        executor.submit(Callable { flushWithinBudget() }).get()
    }

    /** Test seam: writes everything pending now, regardless of the budget, and waits for it. */
    internal fun flushNow() {
        executor.submit(Callable { flushPending() }).get()
    }

    /** Writes what is pending, stops the writer and zeroises the keys. Later changes are not persisted. */
    fun close(timeout: Duration) {
        synchronized(closeLock) {
            if (closed) return
            closed = true
            var complete = false
            try {
                executor.submit(Callable { flushPending() }).get(timeout.toMillis(), TimeUnit.MILLISECONDS)
                complete = failed.isEmpty()
            } catch (_: TimeoutException) {
                complete = false
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            } catch (e: ExecutionException) {
                logger.warn { "DM history: final write failed (${e.cause?.javaClass?.simpleName})" }
            } catch (_: RejectedExecutionException) {
                complete = false
            }
            if (!complete) {
                val pending = HashSet(dirtySnapshot()).apply { addAll(failed) }.size.coerceAtLeast(1)
                logger.warn { "DM history: $pending conversation(s) may not have been written at shutdown" }
            }
            executor.shutdownNow()
            synchronized(keyLock) {
                keysZeroed = true
                aeadKey.fill(0)
                tagKey.fill(0)
            }
        }
    }

    override fun close() = close(DEFAULT_CLOSE_TIMEOUT)

    override fun toString(): String = "EncryptedFileDmHistoryStore(peers=${known.size})"

    /** The complete content of the file named by [tag], with a fresh nonce. Internal so tests can craft content. */
    internal fun seal(
        tag: ByteArray,
        plain: ByteArray,
    ): ByteArray = sealWith(FILE_MAGIC, fileAad(tag), plain)

    internal fun tagFor(peer: Secp256k1PublicKey): ByteArray =
        synchronized(keyLock) {
            check(!keysZeroed) { "the store is closed" }
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(tagKey, "HmacSHA256"))
            mac.update(NAME_TAG_DOMAIN)
            mac.doFinal(peer.bytes)
        }

    private fun dirtySnapshot(): List<Secp256k1PublicKey> = synchronized(dirty) { ArrayList(dirty) }

    /** Everything pending, engaged conversations first so they make it if time runs out. */
    private fun flushPending() {
        val history = store ?: return
        val pending = LinkedHashSet(dirtySnapshot()).apply { addAll(failed) }
        val (engaged, others) = pending.partition { history.weightWithoutTouch(it)?.engaged == true }
        (engaged + others).forEach(::flush)
        scheduleRetry()
    }

    /** Writes what the budget allows, oldest first; the rest stays dirty and is looked at again later. */
    private fun flushWithinBudget() {
        val history = store ?: return
        // once a budget refuses a file, nothing newer may overtake it, or a large file would starve
        val exhausted = HashSet<Bucket>()
        for (peer in dirtySnapshot()) {
            val weight = history.weightWithoutTouch(peer)
            // a removal costs no write
            if (weight != null) {
                val bucket = if (weight.engaged) engagedBucket else unsolicitedBucket
                if (bucket in exhausted) continue
                if (!bucket.tryTake(maxOf(weight.bytes, MIN_WRITE_COST))) {
                    exhausted.add(bucket)
                    continue
                }
            }
            flush(peer)
        }
        scheduleRetry()
        if (synchronized(dirty) { dirty.isNotEmpty() }) scheduleFlush()
    }

    private fun flush(peer: Secp256k1PublicKey) {
        // removed before the snapshot: a change made while writing marks the peer again
        synchronized(dirty) { dirty.remove(peer) }
        try {
            writePeer(peer)
            failed.remove(peer)
        } catch (e: Exception) {
            writeFailures.incrementAndGet()
            val first = failed.isEmpty()
            failed.add(peer)
            if (first) logger.warn { "DM history could not be written (${e.javaClass.simpleName}); will retry" }
        }
    }

    private fun scheduleRetry() {
        if (failed.isEmpty()) {
            retryDelay = flushDelay
            return
        }
        if (closed || !retryScheduled.compareAndSet(false, true)) return
        try {
            executor.schedule(
                Runnable {
                    retryScheduled.set(false)
                    synchronized(dirty) { dirty.addAll(failed) }
                    flushWithinBudget()
                },
                retryDelay.toNanos(),
                TimeUnit.NANOSECONDS,
            )
            retryDelay = minOf(retryDelay.multipliedBy(2), MAX_RETRY_DELAY)
        } catch (_: RejectedExecutionException) {
            retryScheduled.set(false)
        }
    }

    private fun writePeer(peer: Secp256k1PublicKey) {
        val history = store ?: return
        val tag = tagFor(peer)
        val name = tag.toHex() + FILE_SUFFIX
        if (name in blocked) return
        val target = directory.resolve(name)
        val entries = history.snapshotWithoutTouch(peer)
        if (entries == null) {
            // only files this instance has seen are deleted
            if (name in known) {
                if (Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS)) Files.delete(target)
                known.remove(name)
            }
            return
        }
        if (!prepareTarget(name, tag, target)) return
        writeHook?.invoke()
        ensureDirectory()
        if (!markerPresent) writeMarker()
        val plain = DmHistoryFileCodec.encodePlain(peer, entries)
        try {
            writeAtomically(target, seal(tag, plain))
        } finally {
            plain.fill(0)
        }
        known.add(name)
        writes.incrementAndGet()
    }

    /** Whether [target] may be (over)written; a file that was never examined is moved out of the way first. */
    private fun prepareTarget(
        name: String,
        tag: ByteArray,
        target: Path,
    ): Boolean {
        if (Files.notExists(target, LinkOption.NOFOLLOW_LINKS)) return true
        if (!Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS)) {
            blocked.add(name)
            return false
        }
        if (name in known) return true
        val usable =
            when (readFile(target, tag)) {
                FileContent.Missing -> true
                FileContent.Foreign -> false
                FileContent.Invalid, is FileContent.Valid -> moveAside(target)
            }
        if (!usable) blocked.add(name)
        return usable
    }

    private fun disable(cause: Exception): LoadResult {
        disabled = true
        logger.warn { "DM history could not be read (${cause.javaClass.simpleName}); it is kept in memory only" }
        return LoadResult.ForeignDirectory
    }

    private fun foreignDirectory(): LoadResult {
        disabled = true
        logger.warn { "DM history belongs to another identity or format; it is left alone and not persisted" }
        return LoadResult.ForeignDirectory
    }

    private fun loadDirectory(): LoadResult {
        if (Files.notExists(directory, LinkOption.NOFOLLOW_LINKS)) return LoadResult.Loaded(emptyList(), 0, 0, 0)
        if (!Files.isDirectory(directory)) return foreignDirectory()
        val marker = directory.resolve(OWNER_FILE)
        if (!Files.notExists(marker, LinkOption.NOFOLLOW_LINKS)) {
            if (!isOwnMarker(marker)) return foreignDirectory()
            markerPresent = true
        }

        val names = ArrayList<String>()
        val temporary = ArrayList<Path>()
        val scanLimit = maxTrackedPeers * 2L + SCAN_HEADROOM
        var truncated = false
        Files.newDirectoryStream(directory).use { stream ->
            // only conversation files count towards the limit: files set aside are never cleaned up and must not
            // crowd out valid conversations
            for (path in stream) {
                val name = path.fileName.toString()
                if (FILE_NAME.matches(name)) {
                    if (names.size < scanLimit) names.add(name) else truncated = true
                } else if (TEMPORARY_NAME.matches(name) && temporary.size < MAX_STALE_TEMPORARY_FILES) {
                    temporary.add(path)
                }
            }
        }
        if (truncated) logger.warn { "DM history: more conversation files than the scan limit, some were not read" }
        temporary.forEach { runCatching { Files.deleteIfExists(it) } }

        val newest = PriorityQueue<Candidate>(compareBy { it.lastEpochSecond })
        var damaged = 0
        var foreign = 0
        var dropped = 0
        for (name in names) {
            val path = directory.resolve(name)
            val content =
                try {
                    readFile(path, name.removeSuffix(FILE_SUFFIX).hexToByteArray())
                } catch (e: IOException) {
                    logger.warn { "a DM history file could not be read (${e.javaClass.simpleName})" }
                    FileContent.Foreign
                } catch (e: RuntimeException) {
                    logger.warn { "a DM history file could not be decoded (${e.javaClass.simpleName})" }
                    FileContent.Invalid
                }
            when (content) {
                FileContent.Missing -> Unit
                FileContent.Foreign -> {
                    blocked.add(name)
                    foreign++
                }
                FileContent.Invalid ->
                    if (moveAside(path)) {
                        damaged++
                    } else {
                        blocked.add(name)
                        foreign++
                    }
                is FileContent.Valid -> {
                    newest.add(Candidate(name, content.history))
                    known.add(name)
                    if (newest.size > maxTrackedPeers) {
                        val excess = newest.remove()
                        known.remove(excess.name)
                        runCatching { Files.delete(directory.resolve(excess.name)) }
                        dropped++
                    }
                }
            }
        }
        if (!markerPresent && names.isNotEmpty()) {
            try {
                writeMarker()
            } catch (e: IOException) {
                logger.warn { "DM history owner marker could not be written (${e.javaClass.simpleName})" }
            }
        }
        if (damaged + foreign + dropped > 0) {
            logger.warn {
                "DM history: $damaged damaged file(s) set aside, $foreign left alone, $dropped over the cap deleted"
            }
        }
        return LoadResult.Loaded(newest.map { it.history.entries }, damaged, foreign, dropped)
    }

    /** Reads at most [limit] bytes; `null` if the file is longer. */
    private fun readBounded(
        path: Path,
        limit: Int,
    ): ByteArray? {
        val bytes = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS).use { it.readNBytes(limit + 1) }
        return bytes.takeIf { it.size <= limit }
    }

    private fun readFile(
        path: Path,
        tag: ByteArray,
    ): FileContent {
        val attributes =
            try {
                Files.readAttributes(path, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
            } catch (_: NoSuchFileException) {
                return FileContent.Missing
            }
        if (!attributes.isRegularFile) return FileContent.Foreign
        if (attributes.size() > maxFileBytes) return FileContent.Invalid
        val bytes = readBounded(path, maxFileBytes) ?: return FileContent.Invalid
        if (bytes.size <= FILE_MAGIC.size || !bytes.startsWith(FILE_MAGIC)) return FileContent.Invalid
        if (bytes[FILE_MAGIC.size] != VERSION) return FileContent.Foreign
        val plain = open(bytes, fileAad(tag)) ?: return FileContent.Invalid
        return try {
            FileContent.Valid(DmHistoryFileCodec.decodePlain(plain, tag, ::tagFor, maxHistoryPerPeer))
        } catch (_: MalformedDmHistoryException) {
            FileContent.Invalid
        } finally {
            plain.fill(0)
        }
    }

    private fun isOwnMarker(marker: Path): Boolean =
        try {
            val attributes =
                Files.readAttributes(marker, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
            val bytes = if (attributes.isRegularFile) readBounded(marker, MAX_OWNER_BYTES) else null
            bytes != null &&
                bytes.size > OWNER_MAGIC.size &&
                bytes.startsWith(OWNER_MAGIC) &&
                bytes[OWNER_MAGIC.size] == VERSION &&
                open(bytes, ownerAad())?.contentEquals(OWNER_PLAINTEXT) == true
        } catch (e: IOException) {
            logger.warn { "DM history owner marker could not be read (${e.javaClass.simpleName})" }
            false
        }

    private fun moveAside(path: Path): Boolean {
        val base = path.fileName.toString() + ".unreadable"
        for (slot in 0 until MAX_ASIDE_SLOTS) {
            val aside = path.resolveSibling(if (slot == 0) base else "$base.$slot")
            if (!Files.notExists(aside, LinkOption.NOFOLLOW_LINKS)) continue
            return try {
                Files.move(path, aside)
                setAside.incrementAndGet()
                true
            } catch (e: IOException) {
                logger.warn { "a DM history file could not be set aside (${e.javaClass.simpleName})" }
                false
            }
        }
        return false
    }

    private fun fileAad(tag: ByteArray): ByteArray = FILE_MAGIC + byteArrayOf(VERSION) + ownerHash + tag

    private fun ownerAad(): ByteArray = OWNER_MAGIC + byteArrayOf(VERSION) + ownerHash

    private fun sealWith(
        magic: ByteArray,
        aad: ByteArray,
        plain: ByteArray,
    ): ByteArray {
        val nonce = ByteArray(NONCE_BYTES).also(random::nextBytes)
        val sealed = cipher(Cipher.ENCRYPT_MODE, nonce, aad).doFinal(plain)
        return magic + byteArrayOf(VERSION) + nonce + sealed
    }

    /** The plaintext of [bytes], or `null` if it is too short or does not authenticate. */
    private fun open(
        bytes: ByteArray,
        aad: ByteArray,
    ): ByteArray? {
        if (bytes.size < HEADER_BYTES + GCM_TAG_BYTES) return null
        val nonce = bytes.copyOfRange(HEADER_BYTES - NONCE_BYTES, HEADER_BYTES)
        return try {
            cipher(Cipher.DECRYPT_MODE, nonce, aad).doFinal(bytes, HEADER_BYTES, bytes.size - HEADER_BYTES)
        } catch (_: GeneralSecurityException) {
            null
        }
    }

    private fun cipher(
        mode: Int,
        nonce: ByteArray,
        aad: ByteArray,
    ): Cipher =
        synchronized(keyLock) {
            check(!keysZeroed) { "the store is closed" }
            Cipher.getInstance("AES/GCM/NoPadding").also {
                it.init(mode, SecretKeySpec(aeadKey, "AES"), GCMParameterSpec(GCM_TAG_BYTES * 8, nonce))
                it.updateAAD(aad)
            }
        }

    private fun writeMarker() {
        ensureDirectory()
        writeAtomically(directory.resolve(OWNER_FILE), sealWith(OWNER_MAGIC, ownerAad(), OWNER_PLAINTEXT))
        markerPresent = true
    }

    private fun ensureDirectory() {
        if (Files.exists(directory)) return
        try {
            Files.createDirectories(directory)
        } catch (e: IOException) {
            // no cause: its message would carry the path
            throw IOException("DM history directory could not be created (${e.javaClass.simpleName})")
        }
        runCatching { Files.setPosixFilePermissions(directory, PosixFilePermissions.fromString("rwx------")) }
    }

    private fun writeAtomically(
        file: Path,
        content: ByteArray,
    ) {
        val tmp = file.resolveSibling(file.fileName.toString() + ".tmp")
        try {
            Files.deleteIfExists(tmp)
            val options = setOf(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)
            val posix = "posix" in tmp.fileSystem.supportedFileAttributeViews()
            val channel =
                if (posix) {
                    val ownerOnly = PosixFilePermissions.fromString("rw-------")
                    FileChannel.open(tmp, options, PosixFilePermissions.asFileAttribute(ownerOnly))
                } else {
                    FileChannel.open(tmp, options)
                }
            channel.use {
                val buffer = ByteBuffer.wrap(content)
                while (buffer.hasRemaining()) it.write(buffer)
                it.force(true)
            }
            try {
                Files.move(tmp, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
            } catch (_: AtomicMoveNotSupportedException) {
                Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING)
            }
            if (posix) {
                runCatching { Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------")) }
            }
            // best effort: makes the rename itself durable where the platform allows opening a directory
            runCatching {
                FileChannel.open(file.toAbsolutePath().parent, StandardOpenOption.READ).use { it.force(true) }
            }
        } catch (e: IOException) {
            runCatching { Files.deleteIfExists(tmp) }
            // no cause: its message would carry the path
            throw IOException("DM history file could not be written (${e.javaClass.simpleName})")
        }
    }

    companion object {
        /**
         * Loads [directory] into the empty [store] (with that store's caps) and persists its changes from now on.
         */
        fun openAndRestore(
            directory: Path,
            identity: DualKeyIdentity,
            store: DmStore,
        ): EncryptedFileDmHistoryStore {
            val history =
                EncryptedFileDmHistoryStore(
                    directory,
                    identity,
                    store.maxHistoryPerPeer,
                    store.maxTrackedPeers,
                    store.maxHistoryBytesPerPeer,
                )
            val result = history.load()
            if (result is LoadResult.Loaded) store.restore(result.histories)
            history.bind(store)
            return history
        }

        private fun newWriter(): ScheduledExecutorService =
            ScheduledThreadPoolExecutor(1) { task ->
                Thread(task, "lapis-dm-history-writer").apply { isDaemon = true }
            }.apply { removeOnCancelPolicy = true }

        private fun hkdf(
            ikm: ByteArray,
            info: ByteArray,
        ): ByteArray {
            val generator = HKDFBytesGenerator(SHA256Digest())
            generator.init(HKDFParameters(ikm, ByteArray(0), info))
            return ByteArray(KEY_BYTES).also { generator.generateBytes(it, 0, KEY_BYTES) }
        }

        private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

        private fun ByteArray.startsWith(prefix: ByteArray): Boolean =
            size >= prefix.size && prefix.indices.all { this[it] == prefix[it] }
    }
}
