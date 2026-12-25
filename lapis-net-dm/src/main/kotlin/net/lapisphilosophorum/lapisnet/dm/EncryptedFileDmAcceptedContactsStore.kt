package net.lapisphilosophorum.lapisnet.dm

import io.github.oshai.kotlinlogging.KotlinLogging
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
import net.lapisphilosophorum.lapisnet.storage.atrest.AtRestAead
import net.lapisphilosophorum.lapisnet.storage.atrest.AtRestFiles
import net.lapisphilosophorum.lapisnet.storage.atrest.AtRestKeys
import net.lapisphilosophorum.lapisnet.storage.atrest.AtRestOwnerMarker
import net.lapisphilosophorum.lapisnet.storage.atrest.WriteBudgetBucket
import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Duration
import java.util.concurrent.Callable
import java.util.concurrent.ExecutionException
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

private val logger = KotlinLogging.logger {}

/**
 * How many bytes per second [EncryptedFileDmAcceptedContactsStore] may rewrite. The whole set is one file of at most
 * ~135 KiB; the budget keeps a flood of locally triggered changes from turning into fsynced writes without end. Each
 * write is charged at least 16 KiB, and the budget may be overdrawn by one file.
 */
data class DmAcceptedContactsWriteBudget(
    val bytesPerSecond: Long = 64L * 1024,
    val burstBytes: Long = 1L * 1024 * 1024,
) {
    init {
        require(bytesPerSecond > 0) { "write rate must be positive" }
        require(burstBytes > 0) { "write burst must be positive" }
    }
}

private val FILE_MAGIC = "LNAC".toByteArray(Charsets.US_ASCII)
private val OWNER_MAGIC = "LNAO".toByteArray(Charsets.US_ASCII)
private val OWNER_PLAINTEXT = "dm-accepted-contacts-owner".toByteArray(Charsets.US_ASCII)
private val FILE_AAD_SUFFIX = "contacts".toByteArray(Charsets.US_ASCII)
private val AEAD_INFO = "LapisNet:dm-accepted-contacts:aead:v1".toByteArray(Charsets.US_ASCII)
private const val VERSION: Byte = 1
private const val HEADER_BYTES = 4 + 1 + AtRestAead.NONCE_LENGTH
private const val FILE_NAME = "contacts.bin"
private val MAX_RETRY_DELAY = Duration.ofMinutes(5)
private val DEFAULT_CLOSE_TIMEOUT = Duration.ofSeconds(10)

/**
 * The set of [DmAcceptedContacts] on disk, encrypted and authenticated, as a single file:
 *
 * ```
 * <directory>/            0700
 *   owner.bin             "LNAO" | 1 | nonce(12) | AES-256-GCM("dm-accepted-contacts-owner") + tag(16)
 *                         AAD = "LNAO" | 1 | SHA-256(own secp256k1 public key)
 *   contacts.bin          "LNAC" | 1 | nonce(12) | AES-256-GCM(plaintext, see DmAcceptedContactsFileCodec) + tag(16)
 *                         AAD = "LNAC" | 1 | SHA-256(own secp256k1 public key) | "contacts"
 * AES key = HKDF-SHA256(identity secp256k1 private key, salt empty, "LapisNet:dm-accepted-contacts:aead:v1")
 * ```
 *
 * Contacts restored from here bypass the acceptance gates, so everything that is not this node's own authenticated
 * file counts as no contacts at all: a damaged or foreign `contacts.bin` is renamed to `.unreadable*`, one of a newer
 * format, one that is no regular file or one that cannot be read stays where it is (the contacts are then kept in
 * memory only), and a directory whose `owner.bin` belongs to another identity is not touched at all. A file that
 * this instance has not read or written is never overwritten, in particular never with an empty set.
 *
 * Changes are written by one daemon thread: an addition [flushDelay] after the first change, a removal after
 * [urgentFlushDelay] so that the window in which a revoked contact could come back after a crash is small. Writes are
 * limited by [writeBudget]; what exceeds it stays pending. A change of the recency order alone is written with the
 * next change and by [close], never on its own. This store itself does not detect a deleted file or a restored old
 * copy (`RollbackWatermarkService` warns about some of these, see its limits), and whoever holds the disk and the
 * identity key can read everything.
 *
 * Only counts and exception class names are logged: never keys, fingerprints or paths.
 */
class EncryptedFileDmAcceptedContactsStore(
    private val directory: Path,
    identity: DualKeyIdentity,
    private val maxTracked: Int = DmAcceptedContacts.MAX_TRACKED_ACCEPTED_CONTACTS,
    private val flushDelay: Duration = Duration.ofSeconds(5),
    private val urgentFlushDelay: Duration = Duration.ofMillis(200),
    private val random: SecureRandom = SecureRandom(),
    executor: ScheduledExecutorService? = null,
    private val writeBudget: DmAcceptedContactsWriteBudget = DmAcceptedContactsWriteBudget(),
) : DmAcceptedContactsSink,
    AutoCloseable {
    sealed interface LoadResult {
        /** [contacts] least recently used first; [setAside] = a damaged file was renamed. */
        class Loaded(
            val contacts: List<Secp256k1PublicKey>,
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
            val contacts: List<Secp256k1PublicKey>,
        ) : FileContent
    }

    private val maxFileBytes: Int
    private val executor: ScheduledExecutorService
    private val aead: AtRestAead
    private val ownerHash: ByteArray =
        MessageDigest.getInstance("SHA-256").digest(identity.secp256k1KeyPair.publicKey.bytes)
    private val ownerMarker: AtRestOwnerMarker
    private val file: Path get() = directory.resolve(FILE_NAME)

    private var loaded = false

    @Volatile private var contacts: DmAcceptedContacts? = null

    @Volatile private var disabled = false

    @Volatile private var blocked = false

    @Volatile private var markerPresent = false

    @Volatile private var closed = false
    private val closeLock = Any()

    /** The file was read or written by this instance, so it may be overwritten. Writer thread (and load). */
    @Volatile private var known = false

    /** The versions of the set that is on disk. Writer thread (and bind). */
    @Volatile private var written = DmAcceptedContacts.Versions(0, 0)

    private var warnedUnwritable = false
    private var failed = false
    private val flushScheduled = AtomicBoolean(false)
    private val urgentScheduled = AtomicBoolean(false)
    private val retryScheduled = AtomicBoolean(false)

    /** Only touched on the writer thread. */
    private var retryDelay: Duration = flushDelay
    private val bucket = WriteBudgetBucket(writeBudget.bytesPerSecond, writeBudget.burstBytes) { nanoTime() }

    /** Test seam: the clock of the write budget. */
    @Volatile internal var nanoTime: () -> Long = System::nanoTime

    internal val writes = AtomicLong()
    internal val setAside = AtomicLong()
    internal val writeFailures = AtomicLong()

    /** Test seam: runs on the writer before every write of the file. */
    @Volatile internal var writeHook: (() -> Unit)? = null

    init {
        require(maxTracked >= 1) { "maxTracked must be positive" }
        require(!flushDelay.isNegative && !flushDelay.isZero) { "flushDelay must be positive" }
        require(!urgentFlushDelay.isNegative) { "urgentFlushDelay must not be negative" }
        maxFileBytes =
            4 + 1 + AtRestAead.OVERHEAD_BYTES + DmAcceptedContactsFileCodec.PLAIN_HEADER_BYTES +
            maxTracked * DmAcceptedContactsFileCodec.ENTRY_BYTES
        val ikm = identity.secp256k1KeyPair.privateKey.bytes
        try {
            aead = AtRestAead(AtRestKeys.hkdf(ikm, AEAD_INFO), random)
        } finally {
            ikm.fill(0)
        }
        ownerMarker = AtRestOwnerMarker(OWNER_MAGIC, OWNER_PLAINTEXT, ownerHash, aead)
        this.executor = executor ?: newWriter()
    }

    /** Reads the directory. Never throws because of what is in it. Call once, before [bind]. */
    @Synchronized
    fun load(): LoadResult {
        check(!loaded) { "load() was already called" }
        check(!closed) { "the store is closed" }
        loaded = true
        return try {
            loadDirectory()
        } catch (e: IOException) {
            disable("could not be read (${e.javaClass.simpleName})")
        } catch (e: RuntimeException) {
            disable("could not be read (${e.javaClass.simpleName})")
        }
    }

    /** Starts persisting the changes of [contacts]; call after they were restored. */
    fun bind(contacts: DmAcceptedContacts) {
        check(loaded) { "load() must run first" }
        check(this.contacts == null) { "already bound" }
        require(contacts.maxTracked == maxTracked) { "the cap of the set and of the store differ" }
        this.contacts = contacts
        written = contacts.versions()
        contacts.attachSink(this)
    }

    override fun contactsChanged(urgent: Boolean) {
        if (closed || disabled) return
        if (urgent) scheduleUrgentFlush() else scheduleFlush()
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

    private fun scheduleUrgentFlush() {
        if (closed || !urgentScheduled.compareAndSet(false, true)) return
        try {
            executor.schedule(
                Runnable {
                    urgentScheduled.set(false)
                    flushWithinBudget()
                },
                urgentFlushDelay.toNanos(),
                TimeUnit.NANOSECONDS,
            )
        } catch (_: RejectedExecutionException) {
            urgentScheduled.set(false)
        }
    }

    /** Test seam: runs one regular, budget-limited flush now and waits for it. */
    internal fun flushCycleNow() {
        executor.submit(Callable { flushWithinBudget() }).get()
    }

    /** Test seam: writes everything pending now, regardless of the budget, and waits for it. */
    internal fun flushNow() {
        executor.submit(Callable { flushPending() }).get()
    }

    /** Writes what is pending, stops the writer and zeroises the key. Later changes are not persisted. */
    fun close(timeout: Duration) {
        synchronized(closeLock) {
            if (closed) return
            closed = true
            var complete = false
            try {
                executor.submit(Callable { flushPending() }).get(timeout.toMillis(), TimeUnit.MILLISECONDS)
                complete = !failed
            } catch (_: TimeoutException) {
                complete = false
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            } catch (e: ExecutionException) {
                logger.warn { "Accepted contacts: final write failed (${e.cause?.javaClass?.simpleName})" }
            } catch (_: RejectedExecutionException) {
                complete = false
            }
            if (!complete) logger.warn { "Accepted contacts may not have been written at shutdown" }
            executor.shutdownNow()
            aead.close()
        }
    }

    override fun close() = close(DEFAULT_CLOSE_TIMEOUT)

    override fun toString(): String = "EncryptedFileDmAcceptedContactsStore(REDACTED)"

    /** The complete content of `contacts.bin`, with a fresh nonce. Internal so tests can craft content. */
    internal fun seal(plain: ByteArray): ByteArray = aead.seal(FILE_MAGIC, VERSION, fileAad(), plain)

    /** Everything that changed, regardless of the budget (shutdown). */
    private fun flushPending() {
        flush(includeOrder = true)
        scheduleRetry()
    }

    /** Writes if the budget allows and the set structurally changed; otherwise it stays pending. */
    private fun flushWithinBudget() {
        val set = contacts ?: return
        val (snapshot, versions) = set.snapshotWithVersions()
        if (versions.structural != written.structural) {
            val cost = maxOf(estimatedBytes(snapshot.size), MIN_WRITE_COST)
            if (!bucket.tryTake(cost)) {
                scheduleFlush()
                return
            }
            flush(includeOrder = false)
        }
        scheduleRetry()
    }

    private fun estimatedBytes(count: Int): Long =
        (4 + 1 + AtRestAead.OVERHEAD_BYTES + DmAcceptedContactsFileCodec.PLAIN_HEADER_BYTES).toLong() +
            count.toLong() * DmAcceptedContactsFileCodec.ENTRY_BYTES

    private fun flush(includeOrder: Boolean) {
        val set = contacts ?: return
        val (snapshot, versions) = set.snapshotWithVersions()
        val changed = versions.structural != written.structural || (includeOrder && versions.order != written.order)
        if (!changed) {
            failed = false
            return
        }
        try {
            if (write(snapshot)) written = versions
            failed = false
        } catch (e: Exception) {
            writeFailures.incrementAndGet()
            val first = !failed
            failed = true
            if (first) logger.warn { "Accepted contacts could not be written (${e.javaClass.simpleName}); will retry" }
        }
    }

    private fun scheduleRetry() {
        if (!failed) {
            retryDelay = flushDelay
            return
        }
        if (closed || !retryScheduled.compareAndSet(false, true)) return
        try {
            executor.schedule(
                Runnable {
                    retryScheduled.set(false)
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

    /** `true` if [snapshot] is now on disk or needs no writing (so the versions may be taken as written). */
    private fun write(snapshot: List<Secp256k1PublicKey>): Boolean {
        if (disabled || blocked) {
            warnUnwritable()
            return false
        }
        // never write nothing over a file this instance does not know (and no point in creating one)
        if (snapshot.isEmpty() && !known) return true
        if (!prepareTarget()) {
            warnUnwritable()
            return false
        }
        writeHook?.invoke()
        ensureDirectory()
        if (!markerPresent) writeMarker()
        val plain = DmAcceptedContactsFileCodec.encodePlain(snapshot)
        try {
            AtRestFiles.writeAtomically(file, seal(plain), "Accepted contacts")
        } finally {
            plain.fill(0)
        }
        known = true
        writes.incrementAndGet()
        return true
    }

    private fun warnUnwritable() {
        if (warnedUnwritable) return
        warnedUnwritable = true
        logger.warn { "Accepted contacts are kept in memory only (the file on disk is not ours or not usable)" }
    }

    /** Whether the file may be (over)written; one that was never examined is moved out of the way first. */
    private fun prepareTarget(): Boolean {
        if (Files.notExists(file, LinkOption.NOFOLLOW_LINKS)) return true
        if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
            blocked = true
            return false
        }
        if (known) return true
        val usable =
            try {
                when (readFile()) {
                    FileContent.Missing -> true
                    FileContent.Foreign -> false
                    FileContent.Invalid, is FileContent.Valid -> moveAside()
                }
            } catch (_: IOException) {
                false
            }
        if (!usable) blocked = true
        return usable
    }

    private fun disable(what: String): LoadResult {
        disabled = true
        logger.warn { "Accepted contacts $what; they are kept in memory only" }
        return LoadResult.NotPersisted
    }

    private fun loadDirectory(): LoadResult {
        if (Files.notExists(directory, LinkOption.NOFOLLOW_LINKS)) return LoadResult.Loaded(emptyList(), false)
        if (!Files.isDirectory(directory)) return disable("directory is not a directory")
        val marker = directory.resolve(AtRestOwnerMarker.FILE_NAME)
        if (!Files.notExists(marker, LinkOption.NOFOLLOW_LINKS)) {
            val own =
                ownerMarker.isOwn(marker) {
                    logger.warn { "Accepted contacts owner marker could not be read (${it.javaClass.simpleName})" }
                }
            if (!own) return disable("belong to another identity or format and are left alone")
            markerPresent = true
        }
        runCatching { Files.deleteIfExists(directory.resolve("$FILE_NAME.tmp")) }

        val content =
            try {
                readFile()
            } catch (e: IOException) {
                logger.warn { "The accepted contacts file could not be read (${e.javaClass.simpleName})" }
                FileContent.Foreign
            } catch (e: RuntimeException) {
                logger.warn { "The accepted contacts file could not be decoded (${e.javaClass.simpleName})" }
                FileContent.Invalid
            }
        return when (content) {
            FileContent.Missing -> LoadResult.Loaded(emptyList(), false)
            FileContent.Foreign -> {
                blocked = true
                logger.warn { "The accepted contacts file is not usable and left alone; they are kept in memory only" }
                LoadResult.NotPersisted
            }
            FileContent.Invalid ->
                if (moveAside()) {
                    logger.warn { "A damaged accepted contacts file was set aside" }
                    LoadResult.Loaded(emptyList(), true)
                } else {
                    blocked = true
                    LoadResult.NotPersisted
                }
            is FileContent.Valid -> {
                known = true
                if (!markerPresent) {
                    try {
                        writeMarker()
                    } catch (e: IOException) {
                        logger.warn {
                            "Accepted contacts owner marker could not be written (${e.javaClass.simpleName})"
                        }
                    }
                }
                LoadResult.Loaded(content.contacts, false)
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
        if (bytes.size <= FILE_MAGIC.size || !bytes.startsWith(FILE_MAGIC)) return FileContent.Invalid
        if (bytes[FILE_MAGIC.size] != VERSION) return FileContent.Foreign
        val plain = aead.open(bytes, HEADER_BYTES, fileAad()) ?: return FileContent.Invalid
        return try {
            FileContent.Valid(DmAcceptedContactsFileCodec.decodePlain(plain, maxTracked))
        } catch (_: MalformedDmAcceptedContactsException) {
            FileContent.Invalid
        } finally {
            plain.fill(0)
        }
    }

    private fun moveAside(): Boolean {
        val moved =
            AtRestFiles.moveAside(file) {
                logger.warn { "The accepted contacts file could not be set aside (${it.javaClass.simpleName})" }
            }
        if (moved) setAside.incrementAndGet()
        return moved
    }

    private fun fileAad(): ByteArray = FILE_MAGIC + byteArrayOf(VERSION) + ownerHash + FILE_AAD_SUFFIX

    private fun writeMarker() {
        ensureDirectory()
        ownerMarker.write(directory, "Accepted contacts")
        markerPresent = true
    }

    private fun ensureDirectory() = AtRestFiles.ensureOwnerOnlyDirectory(directory, "Accepted contacts")

    companion object {
        /** Loads [directory] into the empty [contacts] (with that set's cap) and persists its changes from now on. */
        fun openAndRestore(
            directory: Path,
            identity: DualKeyIdentity,
            contacts: DmAcceptedContacts,
        ): EncryptedFileDmAcceptedContactsStore {
            val store = EncryptedFileDmAcceptedContactsStore(directory, identity, contacts.maxTracked)
            val result = store.load()
            if (result is LoadResult.Loaded) contacts.restore(result.contacts)
            store.bind(contacts)
            return store
        }

        private fun newWriter(): ScheduledExecutorService =
            ScheduledThreadPoolExecutor(1) { task ->
                Thread(task, "lapis-dm-contacts-writer").apply { isDaemon = true }
            }.apply { removeOnCancelPolicy = true }

        private fun ByteArray.startsWith(prefix: ByteArray): Boolean =
            size >= prefix.size && prefix.indices.all { this[it] == prefix[it] }
    }
}
