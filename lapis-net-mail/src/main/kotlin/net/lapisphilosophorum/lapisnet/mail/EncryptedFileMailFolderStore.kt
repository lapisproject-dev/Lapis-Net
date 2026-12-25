package net.lapisphilosophorum.lapisnet.mail

import io.github.oshai.kotlinlogging.KotlinLogging
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
import net.lapisphilosophorum.lapisnet.storage.atrest.AtRestAead
import net.lapisphilosophorum.lapisnet.storage.atrest.AtRestFiles
import net.lapisphilosophorum.lapisnet.storage.atrest.AtRestKeys
import net.lapisphilosophorum.lapisnet.storage.atrest.AtRestNameTagger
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
import java.util.PriorityQueue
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

/** A small file costs an fsync too, so no write is charged less than this. */
internal const val MIN_MAIL_WRITE_COST = 16L * 1024
private const val VERSION: Byte = 1
private const val HEADER_BYTES = 4 + 1 + AtRestAead.NONCE_LENGTH
private const val MAX_STALE_TEMPORARY_FILES = 64
private const val SCAN_HEADROOM = 64L
private val MAX_RETRY_DELAY = Duration.ofMinutes(5)
private val DEFAULT_CLOSE_TIMEOUT = Duration.ofSeconds(10)

/** Which folder a store persists; every value has its own keys, magic numbers and file names. */
enum class MailFolderKind(
    internal val fileMagic: String,
    internal val ownerMagic: String,
    internal val slug: String,
    internal val suffix: String,
    internal val label: String,
    internal val maxPlainBytes: Int,
) {
    INBOX("LNMI", "LNIO", "mail-inbox", ".lmi", "mail inbox", MailFolderFileCodec.MAX_INBOX_PLAIN_BYTES),
    SENT("LNMS", "LNSO", "mail-sent", ".lms", "sent mail folder", MailFolderFileCodec.MAX_SENT_PLAIN_BYTES),
}

/**
 * [InboxIndex] or [SentFolder] on disk, encrypted and authenticated, one file per mail, written once and deleted when
 * the mail leaves the folder:
 *
 * ```
 * <directory>/            0700
 *   owner.bin             "LNIO"/"LNSO" | 1 | nonce(12) | AES-256-GCM("mail-inbox-owner"/"mail-sent-owner") + tag(16)
 *                         AAD = magic | 1 | SHA-256(own secp256k1 public key)
 *   <nameTag hex>.lmi     "LNMI" | 1 | nonce(12) | AES-256-GCM(plaintext, see MailFolderFileCodec) + tag(16)
 *   <nameTag hex>.lms     "LNMS" | 1 | ... (sent folder)
 *                         AAD = magic | 1 | SHA-256(own secp256k1 public key) | nameTag(32)
 * AES key = HKDF-SHA256(identity secp256k1 private key, salt empty, "LapisNet:<folder>:aead:v1")
 * tag key = HKDF-SHA256(same ikm, salt empty, "LapisNet:<folder>:name-tag:v1")
 * nameTag = HMAC-SHA256(tag key, "LapisNet:<folder>-tag:v1" | envelope content id)
 * ```
 *
 * On load every mail is verified like a fresh one (signature, addressing respectively authorship, content CID); the
 * acceptance policy is not run again. A file that fails is never overwritten: it is renamed to `.unreadable*`, one of
 * another format version or one that is no regular file stays where it is. A directory whose `owner.bin` belongs to
 * another identity is not touched at all.
 *
 * Changes are written by one daemon thread, [flushDelay] after the first one, so a crash can lose that much. New files
 * are limited by the write budget: what exceeds it stays pending and is written in the order it arrived, so under a
 * flood considerably more can be lost. Deletions cost nothing. [close] writes what is pending within its timeout.
 * This store itself does not detect a deleted file or a restored old copy (`RollbackWatermarkService` warns about
 * some of these, see its limits), and whoever holds the disk and the identity key can read everything.
 *
 * Only counts and exception class names are logged: never content, keys, tags, peer keys or paths.
 */
class EncryptedFileMailFolderStore private constructor(
    private val directory: Path,
    private val kind: MailFolderKind,
    private val ownKeyPair: Secp256k1KeyPair,
    private val maxEntries: Int,
    private val flushDelay: Duration,
    private val random: SecureRandom,
    executor: ScheduledExecutorService?,
    bytesPerSecond: Long,
    burstBytes: Long,
) : AutoCloseable {
    sealed interface LoadResult {
        /**
         * [entries] mails were restored. [setAside] damaged files were renamed, [foreign] ones were left alone,
         * [dropped] ones exceeded the cap and were deleted.
         */
        class Loaded(
            val entries: Int,
            val setAside: Int,
            val foreign: Int,
            val dropped: Int,
        ) : LoadResult

        /** The directory is not ours (or unreadable): nothing is loaded and nothing will be written. */
        data object ForeignDirectory : LoadResult
    }

    private sealed interface PendingOp {
        class Write(
            val sequence: Long,
            val message: Any,
        ) : PendingOp {
            /** Guarded by the queue: a failed write waits for the retry. */
            var failed = false
        }

        class Delete : PendingOp {
            var failed = false
        }
    }

    private class Restored(
        val sequence: Long,
        val contentId: MailContentId,
        val message: Any,
        val name: String,
    )

    private sealed interface FileContent {
        data object Missing : FileContent

        data object Invalid : FileContent

        data object Foreign : FileContent

        class Valid(
            val entry: Restored,
        ) : FileContent
    }

    private val fileMagic = kind.fileMagic.toByteArray(Charsets.US_ASCII)
    private val nameTagDomain = "LapisNet:${kind.slug}-tag:v1".toByteArray(Charsets.US_ASCII)
    private val fileName = Regex("^[0-9a-f]{64}\\${kind.suffix}$")
    private val temporaryName = Regex("^[0-9a-f]{64}\\${kind.suffix}\\.tmp$")
    private val maxFileBytes = 4 + 1 + AtRestAead.OVERHEAD_BYTES + kind.maxPlainBytes
    private val ownerHash: ByteArray = MessageDigest.getInstance("SHA-256").digest(ownKeyPair.publicKey.bytes)
    private val aead: AtRestAead
    private val tagger: AtRestNameTagger
    private val ownerMarker: AtRestOwnerMarker
    private val executor: ScheduledExecutorService

    @Volatile private var disabled = false

    @Volatile private var markerPresent = false

    @Volatile private var closed = false
    private val closeLock = Any()

    /**
     * Guards [pending], [onDisk], [inFlight] and [nextSequence]. Lock order: index/folder monitor, then this; nothing
     * is called while it is held.
     */
    private val queue = Any()

    /** In the order the changes arrived; at most one per mail, so it is bounded by the cap of the folder. */
    private val pending = LinkedHashMap<MailContentId, PendingOp>()

    /** The mails that have a file. */
    private val onDisk = HashSet<MailContentId>()

    /** The mail the writer is writing right now. */
    private var inFlight: MailContentId? = null
    private var nextSequence = 0L

    /** Only touched on the writer thread (and by the load, before anything is scheduled). */
    private val blocked = HashSet<String>()
    private var retryDelay: Duration = flushDelay

    private val flushScheduled = AtomicBoolean(false)
    private val retryScheduled = AtomicBoolean(false)
    private val bucket = WriteBudgetBucket(bytesPerSecond, burstBytes) { nanoTime() }

    /** Test seam: the clock of the write budget. */
    @Volatile internal var nanoTime: () -> Long = System::nanoTime

    /** Test seam: runs on the writer before every write of a mail file. */
    @Volatile internal var writeHook: (() -> Unit)? = null

    internal val writes = AtomicLong()
    internal val bytesWritten = AtomicLong()
    internal val setAside = AtomicLong()
    internal val writeFailures = AtomicLong()

    /** Mails that could not be written because re-encoding them does not give back the signed content. */
    internal val unpersistable = AtomicLong()

    /** The outcome of loading the directory. */
    var loadResult: LoadResult = LoadResult.ForeignDirectory
        private set

    init {
        require(maxEntries >= 1) { "maxEntries must be positive" }
        require(!flushDelay.isNegative && !flushDelay.isZero) { "flushDelay must be positive" }
        val ikm = ownKeyPair.privateKey.bytes
        try {
            aead = AtRestAead(AtRestKeys.hkdf(ikm, info("aead")), random)
            tagger = AtRestNameTagger(AtRestKeys.hkdf(ikm, info("name-tag")))
        } finally {
            ikm.fill(0)
        }
        ownerMarker =
            AtRestOwnerMarker(
                kind.ownerMagic.toByteArray(Charsets.US_ASCII),
                "${kind.slug}-owner".toByteArray(Charsets.US_ASCII),
                ownerHash,
                aead,
            )
        this.executor = executor ?: newWriter(kind)
    }

    private fun info(purpose: String) = "LapisNet:${kind.slug}:$purpose:v1".toByteArray(Charsets.US_ASCII)

    private fun restoreInbox(index: InboxIndex) {
        check(kind == MailFolderKind.INBOX)
        val messages = load().map { it as InboxMessage }
        if (disabled) return
        index.restore(messages)
        index.attachSink(sink { MailContentId(it.envelope.contentId()) })
    }

    private fun restoreSent(folder: SentFolder) {
        check(kind == MailFolderKind.SENT)
        val messages = load().map { it as SentMessage }
        if (disabled) return
        folder.restore(messages)
        folder.attachSink(sink { MailContentId(it.envelope.contentId()) })
    }

    private fun <T : Any> sink(contentIdOf: (T) -> MailContentId): MailFolderSink<T> =
        object : MailFolderSink<T> {
            override fun added(message: T) = enqueueWrite(contentIdOf(message), message)

            override fun removed(contentId: MailContentId) = enqueueDelete(contentId)
        }

    private fun enqueueWrite(
        contentId: MailContentId,
        message: Any,
    ) {
        if (closed || disabled) return
        synchronized(queue) {
            // removed first: a re-added mail goes to the end of the queue
            pending.remove(contentId)
            pending[contentId] = PendingOp.Write(nextSequence++, message)
        }
        scheduleFlush()
    }

    private fun enqueueDelete(contentId: MailContentId) {
        if (closed || disabled) return
        synchronized(queue) {
            // a mail that never reached the disk is simply forgotten
            pending.remove(contentId)
            if (contentId in onDisk || contentId == inFlight) pending[contentId] = PendingOp.Delete()
        }
        scheduleFlush()
    }

    private fun scheduleFlush() {
        if (closed || !flushScheduled.compareAndSet(false, true)) return
        try {
            executor.schedule(
                Runnable {
                    flushScheduled.set(false)
                    flush(limited = true)
                },
                flushDelay.toNanos(),
                TimeUnit.NANOSECONDS,
            )
        } catch (_: RejectedExecutionException) {
            flushScheduled.set(false)
        }
    }

    /** Test seam: runs one regular, budget-limited flush now and waits for it. */
    internal fun flushCycleNow() {
        executor.submit(Callable { flush(limited = true) }).get()
    }

    /** Test seam: writes everything pending now, regardless of the budget, and waits for it. */
    internal fun flushNow() {
        executor.submit(Callable { flush(limited = false) }).get()
    }

    /** Test seam: the number of changes not yet on disk. */
    internal fun pendingCount(): Int = synchronized(queue) { pending.size }

    /**
     * Deletions first, then writes in the order they arrived. A [limited] flush stops writing once the budget refuses
     * a file (nothing newer may overtake it) and leaves failed changes to the retry.
     */
    private fun flush(limited: Boolean) {
        if (disabled) return
        val work =
            synchronized(queue) { pending.entries.map { it.key to it.value } }
                .sortedBy { it.second !is PendingOp.Delete }
        var exhausted = false
        for ((contentId, op) in work) {
            if (Thread.currentThread().isInterrupted) return
            val skip =
                synchronized(queue) {
                    pending[contentId] !== op ||
                        (limited && op.hasFailed()) ||
                        (exhausted && op is PendingOp.Write)
                }
            if (skip) continue
            try {
                when (op) {
                    is PendingOp.Delete -> delete(contentId, op)
                    is PendingOp.Write -> if (!write(contentId, op, limited)) exhausted = true
                }
            } catch (e: Exception) {
                writeFailures.incrementAndGet()
                val first =
                    synchronized(queue) {
                        val none = pending.values.none { it.hasFailed() }
                        when (op) {
                            is PendingOp.Write -> op.failed = true
                            is PendingOp.Delete -> op.failed = true
                        }
                        none
                    }
                if (first) {
                    logger.warn { "${kind.label} could not be written (${e.javaClass.simpleName}); will retry" }
                }
            }
        }
        if (!limited) return
        scheduleRetry()
        if (synchronized(queue) { pending.values.any { !it.hasFailed() } }) scheduleFlush()
    }

    private fun PendingOp.hasFailed(): Boolean =
        when (this) {
            is PendingOp.Write -> failed
            is PendingOp.Delete -> failed
        }

    private fun scheduleRetry() {
        if (synchronized(queue) { pending.values.none { it.hasFailed() } }) {
            retryDelay = flushDelay
            return
        }
        if (closed || !retryScheduled.compareAndSet(false, true)) return
        try {
            executor.schedule(
                Runnable {
                    retryScheduled.set(false)
                    synchronized(queue) {
                        pending.values.forEach {
                            when (it) {
                                is PendingOp.Write -> it.failed = false
                                is PendingOp.Delete -> it.failed = false
                            }
                        }
                    }
                    flush(limited = true)
                },
                retryDelay.toNanos(),
                TimeUnit.NANOSECONDS,
            )
            retryDelay = minOf(retryDelay.multipliedBy(2), MAX_RETRY_DELAY)
        } catch (_: RejectedExecutionException) {
            retryScheduled.set(false)
        }
    }

    private fun delete(
        contentId: MailContentId,
        op: PendingOp,
    ) {
        val name = nameOf(contentId)
        val target = directory.resolve(name)
        if (name !in blocked && Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS)) Files.delete(target)
        synchronized(queue) {
            onDisk.remove(contentId)
            pending.remove(contentId, op)
        }
    }

    /** `false` if the write budget refused the file. */
    private fun write(
        contentId: MailContentId,
        op: PendingOp.Write,
        limited: Boolean,
    ): Boolean {
        val name = nameOf(contentId)
        val target = directory.resolve(name)
        val plain = encode(op)
        if (plain == null) {
            if (unpersistable.incrementAndGet().let { it == 1L || it % 100 == 0L }) {
                logger.warn { "${kind.label}: ${unpersistable.get()} mail(s) could not be re-encoded, not persisted" }
            }
            synchronized(queue) { pending.remove(contentId, op) }
            return true
        }
        try {
            val size = 4 + 1 + AtRestAead.OVERHEAD_BYTES + plain.size
            if (limited && !bucket.tryTake(maxOf(size.toLong(), MIN_MAIL_WRITE_COST))) return false
            synchronized(queue) {
                if (pending[contentId] !== op) return true
                inFlight = contentId
            }
            try {
                if (!prepareTarget(contentId, name, target)) {
                    synchronized(queue) { pending.remove(contentId, op) }
                    return true
                }
                writeHook?.invoke()
                ensureDirectory()
                if (!markerPresent) writeMarker()
                AtRestFiles.writeAtomically(target, seal(tagFor(contentId), plain), kind.label)
                writes.incrementAndGet()
                bytesWritten.addAndGet(size.toLong())
                synchronized(queue) {
                    onDisk.add(contentId)
                    pending.remove(contentId, op)
                }
            } finally {
                synchronized(queue) { inFlight = null }
            }
        } finally {
            plain.fill(0)
        }
        return true
    }

    /** The file plaintext, or `null` if the re-encoded mail would not match its signed content CID. */
    private fun encode(op: PendingOp.Write): ByteArray? =
        try {
            when (val message = op.message) {
                is InboxMessage -> {
                    val body =
                        when (val payload = message.payload) {
                            is InboxPayload.Plaintext -> MessageBodyCodec.encode(payload.body)
                            is InboxPayload.Sealed -> SealedBodyCodec.encode(payload.sealedBody)
                        }
                    if (MessageBodyCodec.cidFor(body) != message.envelope.contentCid) {
                        null
                    } else {
                        MailFolderFileCodec.encodeInbox(
                            op.sequence,
                            MessageEnvelopeCodec.encode(message.envelope),
                            body,
                        )
                    }
                }
                is SentMessage -> {
                    val plainBody = MessageBodyCodec.encode(message.body)
                    val sealed = message.sealedBody?.let(SealedBodyCodec::encode)
                    if (MessageBodyCodec.cidFor(sealed ?: plainBody) != message.envelope.contentCid) {
                        null
                    } else {
                        MailFolderFileCodec.encodeSent(
                            op.sequence,
                            MessageEnvelopeCodec.encode(message.envelope),
                            plainBody,
                            sealed,
                        )
                    }
                }
                else -> null
            }
        } catch (_: IllegalArgumentException) {
            null
        }

    /** Whether [target] may be (over)written; a file that was never examined is moved out of the way first. */
    private fun prepareTarget(
        contentId: MailContentId,
        name: String,
        target: Path,
    ): Boolean {
        if (name in blocked) return false
        if (Files.notExists(target, LinkOption.NOFOLLOW_LINKS)) return true
        if (!Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS)) {
            blocked.add(name)
            return false
        }
        if (synchronized(queue) { contentId in onDisk }) return true
        val usable =
            when (readFile(target, name)) {
                FileContent.Missing -> true
                FileContent.Foreign -> false
                FileContent.Invalid, is FileContent.Valid -> moveAside(target)
            }
        if (!usable) blocked.add(name)
        return usable
    }

    /** Writes what is pending, stops the writer and zeroises the keys. Later changes are not persisted. */
    fun close(timeout: Duration) {
        synchronized(closeLock) {
            if (closed) return
            closed = true
            var complete = false
            try {
                executor.submit(Callable { flush(limited = false) }).get(timeout.toMillis(), TimeUnit.MILLISECONDS)
                complete = true
            } catch (_: TimeoutException) {
                complete = false
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            } catch (e: ExecutionException) {
                logger.warn { "${kind.label}: final write failed (${e.cause?.javaClass?.simpleName})" }
            } catch (_: RejectedExecutionException) {
                complete = false
            }
            val left = pendingCount()
            if (!complete || left > 0) {
                logger.warn {
                    "${kind.label}: ${left.coerceAtLeast(1)} change(s) may not have been written at shutdown"
                }
            }
            executor.shutdownNow()
            aead.close()
            tagger.close()
        }
    }

    override fun close() = close(DEFAULT_CLOSE_TIMEOUT)

    override fun toString(): String =
        "EncryptedFileMailFolderStore(kind=$kind, entries=${synchronized(queue) { onDisk.size }})"

    /** The complete content of the file named by [tag], with a fresh nonce. Internal so tests can craft content. */
    internal fun seal(
        tag: ByteArray,
        plain: ByteArray,
    ): ByteArray = aead.seal(fileMagic, VERSION, fileAad(tag), plain)

    internal fun tagFor(contentId: ByteArray): ByteArray = tagger.tag(nameTagDomain, contentId)

    private fun tagFor(contentId: MailContentId): ByteArray = tagFor(contentId.toByteArray())

    private fun nameOf(contentId: MailContentId): String = tagFor(contentId).toHex() + kind.suffix

    private fun fileAad(tag: ByteArray): ByteArray = fileMagic + byteArrayOf(VERSION) + ownerHash + tag

    private fun writeMarker() {
        ensureDirectory()
        ownerMarker.write(directory, kind.label)
        markerPresent = true
    }

    private fun ensureDirectory() = AtRestFiles.ensureOwnerOnlyDirectory(directory, kind.label)

    private fun moveAside(path: Path): Boolean {
        val moved =
            AtRestFiles.moveAside(path) {
                logger.warn { "${kind.label}: a file could not be set aside (${it.javaClass.simpleName})" }
            }
        if (moved) setAside.incrementAndGet()
        return moved
    }

    /** The restored mails, oldest first. Never throws because of what is in the directory. */
    private fun load(): List<Any> =
        try {
            loadDirectory()
        } catch (e: IOException) {
            disable(e)
        } catch (e: RuntimeException) {
            disable(e)
        }

    private fun disable(cause: Exception): List<Any> {
        disabled = true
        loadResult = LoadResult.ForeignDirectory
        logger.warn { "${kind.label} could not be read (${cause.javaClass.simpleName}); it is kept in memory only" }
        return emptyList()
    }

    private fun foreignDirectory(): List<Any> {
        disabled = true
        loadResult = LoadResult.ForeignDirectory
        logger.warn { "${kind.label} belongs to another identity or format; it is left alone and not persisted" }
        return emptyList()
    }

    private fun loadDirectory(): List<Any> {
        if (Files.notExists(directory, LinkOption.NOFOLLOW_LINKS)) {
            loadResult = LoadResult.Loaded(0, 0, 0, 0)
            return emptyList()
        }
        if (!Files.isDirectory(directory)) return foreignDirectory()
        val marker = directory.resolve(AtRestOwnerMarker.FILE_NAME)
        if (!Files.notExists(marker, LinkOption.NOFOLLOW_LINKS)) {
            val own =
                ownerMarker.isOwn(marker) {
                    logger.warn { "${kind.label} owner marker could not be read (${it.javaClass.simpleName})" }
                }
            if (!own) return foreignDirectory()
            markerPresent = true
        }

        val names = ArrayList<String>()
        val temporary = ArrayList<Path>()
        val scanLimit = maxEntries * 2L + SCAN_HEADROOM
        var truncated = false
        Files.newDirectoryStream(directory).use { stream ->
            // only mail files count towards the limit: files set aside must not crowd out valid mails
            for (path in stream) {
                val name = path.fileName.toString()
                if (fileName.matches(name)) {
                    if (names.size < scanLimit) names.add(name) else truncated = true
                } else if (temporaryName.matches(name) && temporary.size < MAX_STALE_TEMPORARY_FILES) {
                    temporary.add(path)
                }
            }
        }
        if (truncated) logger.warn { "${kind.label}: more files than the scan limit, some were not read" }
        temporary.forEach { runCatching { Files.deleteIfExists(it) } }

        val newest = PriorityQueue<Restored>(compareBy { it.sequence })
        val seen = HashSet<MailContentId>()
        var damaged = 0
        var foreign = 0
        var dropped = 0
        var highest = -1L
        for (name in names) {
            val path = directory.resolve(name)
            val content =
                try {
                    readFile(path, name)
                } catch (e: IOException) {
                    logger.warn { "${kind.label}: a file could not be read (${e.javaClass.simpleName})" }
                    FileContent.Foreign
                } catch (e: Exception) {
                    logger.warn { "${kind.label}: a file could not be decoded (${e.javaClass.simpleName})" }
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
                    val entry = content.entry
                    highest = maxOf(highest, entry.sequence)
                    if (!seen.add(entry.contentId)) continue
                    newest.add(entry)
                    if (newest.size > maxEntries) {
                        val excess = newest.remove()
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
                logger.warn { "${kind.label} owner marker could not be written (${e.javaClass.simpleName})" }
            }
        }
        if (damaged + foreign + dropped > 0) {
            logger.warn {
                "${kind.label}: $damaged damaged file(s) set aside, $foreign left alone, $dropped over the cap deleted"
            }
        }
        val entries = newest.sortedBy { it.sequence }
        synchronized(queue) {
            entries.forEach { onDisk.add(it.contentId) }
            nextSequence = highest + 1
        }
        loadResult = LoadResult.Loaded(entries.size, damaged, foreign, dropped)
        return entries.map { it.message }
    }

    private fun readFile(
        path: Path,
        name: String,
    ): FileContent {
        val attributes =
            try {
                Files.readAttributes(path, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
            } catch (_: NoSuchFileException) {
                return FileContent.Missing
            }
        if (!attributes.isRegularFile) return FileContent.Foreign
        if (attributes.size() > maxFileBytes) return FileContent.Invalid
        val bytes = AtRestFiles.readBounded(path, maxFileBytes) ?: return FileContent.Invalid
        if (bytes.size <= fileMagic.size || !fileMagic.indices.all { bytes[it] == fileMagic[it] }) {
            return FileContent.Invalid
        }
        if (bytes[fileMagic.size] != VERSION) return FileContent.Foreign
        val tag = name.removeSuffix(kind.suffix).hexToByteArray()
        val plain = aead.open(bytes, HEADER_BYTES, fileAad(tag)) ?: return FileContent.Invalid
        return try {
            val entry =
                when (kind) {
                    MailFolderKind.INBOX -> verifyInbox(plain, name)
                    MailFolderKind.SENT -> verifySent(plain, name)
                }
            if (entry != null && MessageDigest.isEqual(tagFor(entry.contentId), tag)) {
                FileContent.Valid(entry)
            } else {
                FileContent.Invalid
            }
        } finally {
            plain.fill(0)
        }
    }

    /** Verifies a stored mail like a fresh one, without the acceptance policy. */
    private fun verifyInbox(
        plain: ByteArray,
        name: String,
    ): Restored? {
        val raw = MailFolderFileCodec.decodeInbox(plain)
        val check =
            InboxGossip.checkEnvelope(raw.envelopeBytes, ownKeyPair.publicKey, null, raw.bodyBytes, "disk")
        if (check !is EnvelopeCheck.Passed) return null
        val envelope = check.envelope
        val payload =
            when (envelope.encryption) {
                EncryptionMode.NONE -> InboxPayload.Plaintext(MessageBodyCodec.decode(raw.bodyBytes))
                EncryptionMode.HYBRID_ECIES -> InboxPayload.Sealed(SealedBodyCodec.decode(raw.bodyBytes))
                EncryptionMode.MLS_ARCHIVE -> return null
            }
        return Restored(raw.sequence, MailContentId(envelope.contentId()), InboxMessage(envelope, payload), name)
    }

    /** Signature, own authorship, content CID and, for sealed mail, that the stored plaintext is what was sealed. */
    private fun verifySent(
        plain: ByteArray,
        name: String,
    ): Restored? {
        val raw = MailFolderFileCodec.decodeSent(plain)
        val envelope = MessageEnvelopeCodec.decode(raw.envelopeBytes)
        if (envelope.sender != ownKeyPair.publicKey || !MessageEnvelope.verify(envelope)) return null
        if ((envelope.encryption == EncryptionMode.HYBRID_ECIES) != (raw.sealedBody != null)) return null
        val content = raw.sealedBody ?: raw.plainBody
        if (MessageBodyCodec.cidFor(content) != envelope.contentCid) return null
        val body = MessageBodyCodec.decode(raw.plainBody)
        val sealedBody = raw.sealedBody?.let(SealedBodyCodec::decode)
        if (sealedBody != null) {
            val opened = MessageBodyCodec.encode(HybridEcies.open(envelope, sealedBody, ownKeyPair))
            val same = MessageDigest.isEqual(opened, raw.plainBody)
            opened.fill(0)
            if (!same) return null
        }
        val message =
            SentMessage(
                envelope,
                body,
                envelope.contentCid,
                sealedBody = sealedBody,
                frameBytes = MailFrameCodec.encode(raw.envelopeBytes, content),
                envelopeCid = MessageBodyCodec.cidFor(raw.envelopeBytes),
            )
        return Restored(raw.sequence, MailContentId(envelope.contentId()), message, name)
    }

    companion object {
        /**
         * Restores [directory] into the empty [index] (with that index's cap) and persists its changes from now on.
         * Must run before the index is reachable from the network.
         */
        fun openAndRestoreInbox(
            directory: Path,
            ownKeyPair: Secp256k1KeyPair,
            index: InboxIndex,
            budget: MailWriteBudget = MailWriteBudget(),
        ): EncryptedFileMailFolderStore =
            openInbox(directory, ownKeyPair, index, budget.inboxBytesPerSecond, budget.inboxBurstBytes)

        /** Like [openAndRestoreInbox], for the sent folder. */
        fun openAndRestoreSent(
            directory: Path,
            ownKeyPair: Secp256k1KeyPair,
            folder: SentFolder,
            budget: MailWriteBudget = MailWriteBudget(),
        ): EncryptedFileMailFolderStore =
            openSent(directory, ownKeyPair, folder, budget.sentBytesPerSecond, budget.sentBurstBytes)

        /** Test seam: [openAndRestoreInbox] with every knob. */
        internal fun openInbox(
            directory: Path,
            ownKeyPair: Secp256k1KeyPair,
            index: InboxIndex,
            bytesPerSecond: Long = MailWriteBudget().inboxBytesPerSecond,
            burstBytes: Long = MailWriteBudget().inboxBurstBytes,
            flushDelay: Duration = Duration.ofSeconds(5),
            executor: ScheduledExecutorService? = null,
            random: SecureRandom = SecureRandom(),
        ): EncryptedFileMailFolderStore =
            EncryptedFileMailFolderStore(
                directory,
                MailFolderKind.INBOX,
                ownKeyPair,
                index.maxTracked,
                flushDelay,
                random,
                executor,
                bytesPerSecond,
                burstBytes,
            ).also { it.restoreInbox(index) }

        /** Test seam: [openAndRestoreSent] with every knob. */
        internal fun openSent(
            directory: Path,
            ownKeyPair: Secp256k1KeyPair,
            folder: SentFolder,
            bytesPerSecond: Long = MailWriteBudget().sentBytesPerSecond,
            burstBytes: Long = MailWriteBudget().sentBurstBytes,
            flushDelay: Duration = Duration.ofSeconds(5),
            executor: ScheduledExecutorService? = null,
            random: SecureRandom = SecureRandom(),
        ): EncryptedFileMailFolderStore =
            EncryptedFileMailFolderStore(
                directory,
                MailFolderKind.SENT,
                ownKeyPair,
                folder.maxTracked,
                flushDelay,
                random,
                executor,
                bytesPerSecond,
                burstBytes,
            ).also { it.restoreSent(folder) }

        private fun newWriter(kind: MailFolderKind): ScheduledExecutorService =
            ScheduledThreadPoolExecutor(1) { task ->
                Thread(task, "lapis-${kind.slug}-writer").apply { isDaemon = true }
            }.apply { removeOnCancelPolicy = true }

        private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }
    }
}
