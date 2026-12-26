package net.lapisphilosophorum.lapisnet.dm

import io.github.oshai.kotlinlogging.KotlinLogging
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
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
import java.time.Instant
import java.time.ZoneOffset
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

private val FILE_MAGIC = "LNDH".toByteArray(Charsets.US_ASCII)
private val OWNER_MAGIC = "LNDO".toByteArray(Charsets.US_ASCII)
private val OWNER_PLAINTEXT = "dm-history-owner".toByteArray(Charsets.US_ASCII)
private const val VERSION: Byte = 1
private val EMPTY = ByteArray(0)

/**
 * A wall clock before this is not believed (an empty clock battery, say): nothing is deleted. The release date of
 * the wave that introduced the expiry, 2026-12-21.
 */
internal const val DM_HISTORY_CLOCK_FLOOR = 1_797_811_200L

/** The high-water mark is only written for its own sake when it has moved this far. */
private const val HIGH_WATER_PERSIST_SECONDS = 7 * SECONDS_PER_DAY
private val DEFAULT_RETENTION_INTERVAL = Duration.ofHours(1)
private const val HEADER_BYTES = 4 + 1 + AtRestAead.NONCE_LENGTH
private const val MAX_STALE_TEMPORARY_FILES = 64
private const val SCAN_HEADROOM = 64L
private const val FILE_SUFFIX = ".dmh"
private val FILE_NAME = Regex("^[0-9a-f]{64}\\.dmh$")
private val TEMPORARY_NAME = Regex("^[0-9a-f]{64}\\.dmh\\.tmp$")
private val AEAD_INFO = "LapisNet:dm-history:aead:v1".toByteArray(Charsets.US_ASCII)
private val NAME_TAG_INFO = "LapisNet:dm-history:name-tag:v1".toByteArray(Charsets.US_ASCII)
private val NAME_TAG_DOMAIN = "LapisNet:dm-history-tag:v1".toByteArray(Charsets.US_ASCII)
private val MAX_RETRY_DELAY = Duration.ofMinutes(5)
private val DEFAULT_CLOSE_TIMEOUT = Duration.ofSeconds(10)

/** How long acknowledgeNotice waits for the writer. */
private val ACKNOWLEDGE_TIMEOUT = Duration.ofSeconds(5)

/**
 * The conversation history of [DmStore] on disk, encrypted and authenticated, one file per peer, with one random
 * key per calendar month (UTC) that is destroyed when the month expires:
 *
 * ```
 * <directory>/            0700
 *   owner.bin             "LNDO" | 1 | nonce(12) | AES-256-GCM("dm-history-owner") + tag(16)
 *                         AAD = "LNDO" | 1 | SHA-256(own secp256k1 public key)
 *   keys.bin              the month keys, see [DmHistoryKeyFile]
 *   <nameTag hex>.dmh     version 2, one segment per month, see [DmHistoryV2Codec]; the plaintext of a segment is
 *                         DmHistoryFileCodec's (peer and that month's entries)
 * AES key = HKDF-SHA256(identity secp256k1 private key, salt empty, "LapisNet:dm-history:aead:v1")
 * tag key = HKDF-SHA256(same ikm, salt empty, "LapisNet:dm-history:name-tag:v1")
 * nameTag = HMAC-SHA256(tag key, "LapisNet:dm-history-tag:v1" | peer compressed secp256k1 key)
 * ```
 *
 * The AES key above only protects `owner.bin` and reads version 1 files (`"LNDH" | 1 | nonce(12) | ciphertext`,
 * written up to v0.17.0), which are migrated to version 2 at load.
 *
 * **Expiry.** A month is deleted [DmHistoryRetention] days after it ended: entries leave memory, the files are
 * rewritten, then the month key is removed from `keys.bin`. A key is durable before the first data that needs it.
 * [DmHistoryClockGuard] keeps a jumping clock from deleting anything. A copy of an older `keys.bin` brings destroyed
 * keys back.
 *
 * A peer only ever rewrites its own file; besides expiry, the only way one peer removes another's is the LRU cap on
 * the number of conversations, exactly as in memory. A file that cannot be read is never overwritten: a damaged one
 * is renamed to `.unreadable*`, one of a newer format, one that is no regular file or one that names an unknown key
 * stays where it is (that conversation is then kept in memory only). A directory whose `owner.bin` belongs to
 * another identity is not touched at all. If `keys.bin` is missing although version 2 files exist, damaged or of a
 * newer format, nothing is saved, deleted or migrated.
 *
 * Changes are written in batches by one daemon thread, [flushDelay] after the first change, so a crash can lose
 * that much. Rewrites are limited by [writeBudget]: what exceeds it stays pending and is written in the order it
 * became dirty, so under a flood the unsolicited conversations (and only those) can lose considerably more.
 * [close] writes what is pending, engaged conversations first, within its timeout. This store itself does not detect a
 * deleted file or a restored old copy (`RollbackWatermarkService` warns about some of these, see its limits), and
 * whoever holds the disk and the identity key can read every month that has not been destroyed.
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
    retention: DmHistoryRetention = DmHistoryRetention.DEFAULT,
    private val wallClock: () -> Long = { Instant.now().epochSecond },
    private val monoClock: () -> Long = System::nanoTime,
    private val timeAnchor: DmHistoryTimeAnchor? = null,
    private val minPlausibleEpochSecond: Long = DM_HISTORY_CLOCK_FLOOR,
    private val retentionInterval: Duration = DEFAULT_RETENTION_INTERVAL,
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
            /** [histories] with the storage month of every entry. */
            internal val segmented: List<List<Pair<Int, DmHistoryEntry>>> = emptyList(),
        ) : LoadResult

        /** The directory is not ours (or unreadable): nothing is loaded and nothing will be written. */
        data object ForeignDirectory : LoadResult
    }

    private enum class FileKind { MISSING, FOREIGN, INVALID, V1, V2 }

    private sealed interface FileContent {
        data object Missing : FileContent

        data object Invalid : FileContent

        data object Foreign : FileContent

        class Valid(
            val history: DecodedPeerHistory,
        ) : FileContent

        /** A version 2 file; [unknown] segments name a key that `keys.bin` does not know. */
        class Segmented(
            val entries: List<Pair<Int, DmHistoryEntry>>,
            val unknown: Int,
        ) : FileContent
    }

    private class Candidate(
        val name: String,
        val entries: List<Pair<Int, DmHistoryEntry>>,
        /** Such a file is never written or deleted. */
        val protected: Boolean,
    ) {
        val lastEpochSecond = entries.last().second.epochSecond
    }

    private val maxFileBytes: Int
    private val maxSegmentedFileBytes: Int
    private val retentionDays: Int = retention.daysOrZero
    private val keyFile: DmHistoryKeyFile

    private val executor: ScheduledExecutorService

    private val aead: AtRestAead
    private val tagger: AtRestNameTagger
    private val ownerHash: ByteArray =
        MessageDigest.getInstance("SHA-256").digest(identity.secp256k1KeyPair.publicKey.bytes)
    private val ownerMarker: AtRestOwnerMarker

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

    // only touched on the writer thread
    private val engagedBucket =
        WriteBudgetBucket(writeBudget.engagedBytesPerSecond, writeBudget.engagedBurstBytes) { nanoTime() }
    private val unsolicitedBucket =
        WriteBudgetBucket(writeBudget.unsolicitedBytesPerSecond, writeBudget.unsolicitedBurstBytes) { nanoTime() }

    /** Test seam: the clock of the write budget. */
    @Volatile internal var nanoTime: () -> Long = System::nanoTime

    /** Only touched by load() and on the writer thread. */
    private var keys = DmHistoryKeyState(GuardState(0))
    private var keysPersisted = false
    private var keysProblem: DmHistoryRetentionState? = null

    /** Guards the key bytes against being zeroised while they are copied. */
    private val keyLock = Any()
    private var keysClosed = false

    @Volatile private var guard: DmHistoryClockGuard? = null

    @Volatile private var destroyedThrough = -1

    @Volatile private var status = DmHistoryRetentionStatus(DmHistoryRetentionState.ACTIVE)

    /** Files whose every segment is unreadable by now; deleted by the next retention run. */
    private val pendingDelete: MutableSet<String> = ConcurrentHashMap.newKeySet()

    private var retentionExecutor: ScheduledThreadPoolExecutor? = null

    /** Test seams of the expiry, the key file and the migration. */
    @Volatile internal var expiryHook: ((ExpiryStep) -> Unit)? = null

    @Volatile internal var keySaveHook: ((saved: Boolean) -> Unit)? = null

    @Volatile internal var migrationHook: ((Path) -> Unit)? = null

    internal enum class ExpiryStep { AFTER_MEMORY, AFTER_FILES, AFTER_KEYS }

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
        require(!retentionInterval.isNegative && !retentionInterval.isZero) { "retentionInterval must be positive" }
        maxFileBytes =
            4 + 1 + AtRestAead.OVERHEAD_BYTES + DmHistoryFileCodec.PLAIN_HEADER_BYTES +
            maxHistoryBytesPerPeer.toInt() + DmHistoryFileCodec.MAX_ENTRY_BYTES
        maxSegmentedFileBytes =
            minOf(
                Int.MAX_VALUE - 1L,
                DmHistoryV2Codec.HEADER_BYTES +
                    maxHistoryPerPeer.toLong() *
                    (DmHistoryV2Codec.SEGMENT_OVERHEAD_BYTES + DmHistoryFileCodec.PLAIN_HEADER_BYTES) +
                    maxHistoryBytesPerPeer + DmHistoryFileCodec.MAX_ENTRY_BYTES,
            ).toInt()
        val ikm = identity.secp256k1KeyPair.privateKey.bytes
        try {
            aead = AtRestAead(AtRestKeys.hkdf(ikm, AEAD_INFO), random)
            tagger = AtRestNameTagger(AtRestKeys.hkdf(ikm, NAME_TAG_INFO))
        } finally {
            ikm.fill(0)
        }
        ownerMarker = AtRestOwnerMarker(OWNER_MAGIC, OWNER_PLAINTEXT, ownerHash, aead)
        keyFile = DmHistoryKeyFile(directory, identity, random)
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
        startRetention()
    }

    override fun storageMonth(): Int {
        val clock = guard ?: return UNTRACKED_MONTH
        return maxOf(DmHistoryMonth.of(clock.effectiveNow()).index, destroyedThrough + 1)
    }

    /** What the expiry is doing. Takes no lock. */
    fun retentionStatus(): DmHistoryRetentionStatus = status

    /**
     * Remembers that the user saw the note about the update. Does nothing while the keys cannot be used.
     *
     * @throws java.util.concurrent.ExecutionException if it could not be saved.
     * @throws java.util.concurrent.TimeoutException if the writer was busy for longer than [timeout].
     * @throws java.util.concurrent.RejectedExecutionException if the store was closed meanwhile.
     */
    fun acknowledgeNotice(timeout: Duration = ACKNOWLEDGE_TIMEOUT): DmHistoryRetentionStatus {
        if (closed || status.state.keysUnusable) return status
        val saved =
            executor.submit(
                Callable {
                    if (keysProblem == null && !keys.noticeAcknowledged) {
                        saveKeys(keys.copy(noticeAcknowledged = true))
                        updateStatus()
                    }
                },
            )
        try {
            saved.get(timeout.toNanos(), TimeUnit.NANOSECONDS)
        } catch (e: TimeoutException) {
            saved.cancel(false)
            throw e
        }
        return status
    }

    private fun startRetention() {
        val scheduler =
            ScheduledThreadPoolExecutor(1) { task ->
                Thread(task, "lapis-dm-history-retention").apply { isDaemon = true }
            }
        retentionExecutor = scheduler
        scheduler.scheduleWithFixedDelay(
            {
                try {
                    retentionCycleNow()
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                } catch (e: Exception) {
                    val cause = (e as? ExecutionException)?.cause ?: e
                    if (!closed) logger.warn { "DM history retention run failed (${cause.javaClass.simpleName})" }
                }
            },
            0,
            retentionInterval.toNanos(),
            TimeUnit.NANOSECONDS,
        )
    }

    /** One run: the chain time is only asked for during a clock pause, and never on the writer thread. */
    internal fun retentionCycleNow() {
        val anchor =
            if (guard?.paused == true) {
                try {
                    timeAnchor?.chainTimeEpochSecond()
                } catch (e: Exception) {
                    logger.info { "DM history retention: chain time not available (${e.javaClass.simpleName})" }
                    null
                }
            } else {
                null
            }
        retentionTickNow(anchor)
    }

    /** Test seam: one retention run with [anchor] as the chain time. */
    internal fun retentionTickNow(anchor: Long?) {
        executor.submit(Callable { retentionTick(anchor) }).get()
    }

    /** Test seam: waits for the run that [bind] started. */
    internal fun awaitStartupTick() {
        retentionExecutor?.submit {}?.get()
    }

    /** Test seam: stops like a killed process, without writing anything. */
    internal fun abandon() {
        closed = true
        retentionExecutor?.shutdownNow()
        executor.shutdownNow()
        executor.awaitTermination(30, TimeUnit.SECONDS)
    }

    private fun retentionTick(anchor: Long?) {
        val history = store ?: return
        val clock = guard ?: return
        if (closed || keysProblem != null) return
        val state = clock.tick(anchor)
        if (state.paused != keys.guard.paused || (state.paused && state != keys.guard)) keepKeys(keys)
        applyRetentionChange(clock.effectiveNow())
        if (!clock.paused && !clock.implausible()) {
            val now = clock.effectiveNow()
            val days =
                DmHistoryRetentionPolicy.effectiveDays(
                    retentionDays,
                    keys.deferUntil,
                    keys.deferFromRetentionDays,
                    now,
                )
            val months = keys.live.keys + history.trackedMonths()
            for (month in DmHistoryRetentionPolicy.expiredMonths(months, now, days)) {
                if (closed) return
                expire(history, month)
            }
            deletePending()
            if (keysPersisted && clock.state().highWater - keys.guard.highWater >= HIGH_WATER_PERSIST_SECONDS) {
                keepKeys(keys)
            }
        }
        updateStatus()
    }

    /** The run time since the last retention run would be lost with the process. Must not stop the final flush. */
    private fun savePauseRunTime() {
        if (keysProblem != null) return
        try {
            if (guard?.countRunTime() == true) keepKeys(keys)
        } catch (e: Exception) {
            logger.warn { "DM history: the run time of a clock pause was not saved (${e.javaClass.simpleName})" }
        }
    }

    private fun applyRetentionChange(now: Long) {
        if (keys.lastRetentionDays != retentionDays) {
            val change =
                DmHistoryRetentionPolicy.change(
                    retentionDays,
                    keys.lastRetentionDays,
                    keys.deferUntil,
                    keys.deferFromRetentionDays,
                    now,
                )
            keepKeys(
                keys.copy(
                    lastRetentionDays = retentionDays,
                    deferUntil = change.deferUntil,
                    deferFromRetentionDays = change.deferFromDays,
                ),
            )
        } else if (keys.deferUntil >= 0 && now >= keys.deferUntil) {
            keepKeys(keys.copy(deferUntil = -1, deferFromRetentionDays = 0))
        }
    }

    /**
     * Memory first (the writer writes from it), then the files, then the key. A stop in between leaves the key, so
     * the next run finishes the job. The key is destroyed even if a file could not be rewritten: its old segment is
     * then unreadable and dropped at the next load.
     */
    private fun expire(
        history: DmStore,
        month: Int,
    ) {
        val count = history.expireThrough(month)
        expiryHook?.invoke(ExpiryStep.AFTER_MEMORY)
        flushPending()
        deletePending()
        expiryHook?.invoke(ExpiryStep.AFTER_FILES)
        val gone =
            keys.live
                .headMap(month + 1)
                .values
                .toList()
        try {
            saveKeys(keys.destroyThrough(month))
        } catch (e: IOException) {
            logger.warn { "DM history: an expired key could not be destroyed (${e.javaClass.simpleName}); will retry" }
            return
        }
        synchronized(keyLock) { gone.forEach { it.key.fill(0) } }
        expiryHook?.invoke(ExpiryStep.AFTER_KEYS)
        logger.info {
            "DM history retention: removed ${count.entries} message(s) of ${count.peers} conversation(s)"
        }
    }

    private fun deletePending() {
        for (name in pendingDelete.toList()) {
            val target = directory.resolve(name)
            try {
                if (Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS)) Files.delete(target)
                pendingDelete.remove(name)
                known.remove(name)
            } catch (e: IOException) {
                logger.warn { "DM history: an expired file could not be deleted (${e.javaClass.simpleName})" }
            }
        }
    }

    /** Saves [next] with the current clock state and only then adopts it. */
    private fun saveKeys(next: DmHistoryKeyState) {
        val state = withClock(next)
        keySaveHook?.invoke(false)
        keyFile.save(state)
        keys = state
        keysPersisted = true
        destroyedThrough = state.destroyedThrough
        keySaveHook?.invoke(true)
    }

    /** For changes that must not get lost in memory even if they cannot be saved now; creates no `keys.bin`. */
    private fun keepKeys(next: DmHistoryKeyState) {
        if (!keysPersisted) {
            keys = next
            return
        }
        try {
            saveKeys(next)
        } catch (e: IOException) {
            keys = next
            logger.warn { "DM history keys could not be written (${e.javaClass.simpleName})" }
        }
    }

    private fun withClock(state: DmHistoryKeyState): DmHistoryKeyState =
        guard?.let { state.copy(guard = it.state()) } ?: state

    /** The key of [month], created and saved first if it is missing. */
    private fun ensureMonthKey(month: Int): DmHistoryMonthKey {
        keys.live[month]?.let { return it }
        val key =
            DmHistoryMonthKey(
                ByteArray(KEY_ID_BYTES).also(random::nextBytes),
                ByteArray(MONTH_KEY_BYTES).also(random::nextBytes),
            )
        saveKeys(keys.withKey(month, key))
        return key
    }

    private fun updateStatus() {
        val problem = keysProblem
        val clock = guard
        if (problem != null || clock == null) {
            status =
                DmHistoryRetentionStatus(
                    problem ?: DmHistoryRetentionState.KEYS_UNREADABLE,
                    retentionDays = retentionDays.takeIf { it != 0 },
                )
            return
        }
        val now = clock.effectiveNow()
        val paused = clock.paused || clock.implausible()
        val deferred = keys.deferUntil >= 0 && now < keys.deferUntil
        val state =
            when {
                paused -> DmHistoryRetentionState.PAUSED_CLOCK
                deferred -> DmHistoryRetentionState.DEFERRED_CHANGE
                retentionDays == 0 -> DmHistoryRetentionState.NEVER
                else -> DmHistoryRetentionState.ACTIVE
            }
        val months = keys.live.keys + (store?.trackedMonths() ?: emptySet())
        val next = if (paused) null else months.minOrNull()?.let { deletionOf(it, deferred) }
        status =
            DmHistoryRetentionStatus(
                state = state,
                retentionDays = retentionDays.takeIf { it != 0 },
                nextDeletionMonth = next?.let { DmHistoryMonth(it.first).label },
                nextDeletionDate = next?.let { dateOf(it.second) },
                migrationMonth = keys.migrationMonth.takeIf { it >= 0 }?.let { DmHistoryMonth(it).label },
                showNotice = keys.migrationMonth >= 0 && !keys.noticeAcknowledged,
                pausedSinceUptimeHours = clock.pausedUptimeHours(),
                pauseReason = if (paused) clock.pauseReason()?.wire else null,
                clockAheadDays = if (paused) clock.clockAheadDays() else null,
                deferredUntilDate = if (deferred) dateOf(keys.deferUntil) else null,
            )
    }

    /** The oldest month and when it goes, or `null` if it is never deleted. */
    private fun deletionOf(
        month: Int,
        deferred: Boolean,
    ): Pair<Int, Long>? {
        val value = DmHistoryMonth(month)
        val newAt =
            if (retentionDays == 0) null else DmHistoryRetentionPolicy.expiresAt(value, retentionDays)
        if (!deferred) return newAt?.let { month to it }
        val oldAt =
            keys.deferFromRetentionDays
                .takeIf { it != 0 }
                ?.let { DmHistoryRetentionPolicy.expiresAt(value, it) }
        val at =
            when {
                oldAt != null && oldAt <= keys.deferUntil -> oldAt
                newAt != null -> maxOf(newAt, keys.deferUntil)
                else -> oldAt
            }
        return at?.let { month to it }
    }

    private fun dateOf(epochSecond: Long): String =
        Instant
            .ofEpochSecond(epochSecond)
            .atZone(ZoneOffset.UTC)
            .toLocalDate()
            .toString()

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
            // interrupts a run that waits for the chain time
            retentionExecutor?.shutdownNow()
            var complete = false
            try {
                executor
                    .submit(
                        Callable {
                            savePauseRunTime()
                            flushPending()
                        },
                    ).get(timeout.toMillis(), TimeUnit.MILLISECONDS)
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
            aead.close()
            tagger.close()
            keyFile.close()
            synchronized(keyLock) {
                keysClosed = true
                keys.zeroize()
            }
        }
    }

    override fun close() = close(DEFAULT_CLOSE_TIMEOUT)

    override fun toString(): String = "EncryptedFileDmHistoryStore(peers=${known.size})"

    /**
     * The complete content of a version 1 file named by [tag], with a fresh nonce. Internal so tests can craft
     * content of the old format.
     */
    internal fun seal(
        tag: ByteArray,
        plain: ByteArray,
    ): ByteArray = aead.seal(FILE_MAGIC, VERSION, fileAad(tag), plain)

    internal fun tagFor(peer: Secp256k1PublicKey): ByteArray = tagger.tag(NAME_TAG_DOMAIN, peer.bytes)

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
        val exhausted = HashSet<WriteBudgetBucket>()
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
        if (keysProblem != null) return
        val tag = tagFor(peer)
        val name = tag.toHex() + FILE_SUFFIX
        if (name in blocked) return
        val target = directory.resolve(name)
        val months = byMonth(history.snapshotByMonthWithoutTouch(peer) ?: emptyList())
        if (months.isEmpty()) {
            // only files this instance has seen are deleted
            if (name in known) {
                if (Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS)) Files.delete(target)
                known.remove(name)
                pendingDelete.remove(name)
            }
            return
        }
        if (!prepareTarget(name, target)) return
        val newMonth = months.keys.any { it !in keys.live }
        // the keys are durable before the first data that needs them
        months.keys.forEach(::ensureMonthKey)
        writeHook?.invoke()
        ensureDirectory()
        if (!markerPresent) writeMarker()
        AtRestFiles.writeAtomically(target, sealSegments(tag, peer, months), "DM history")
        known.add(name)
        pendingDelete.remove(name)
        writes.incrementAndGet()
        if (newMonth) updateStatus()
    }

    /** The entries grouped by storage month, oldest first, without destroyed months. */
    private fun byMonth(entries: List<Pair<Int, DmHistoryEntry>>): Map<Int, List<DmHistoryEntry>> {
        val result = LinkedHashMap<Int, MutableList<DmHistoryEntry>>()
        if (entries.isEmpty()) return result
        val current = storageMonth()
        var last = UNTRACKED_MONTH
        for ((stored, entry) in entries) {
            val month = maxOf(if (stored == UNTRACKED_MONTH) current else stored, last)
            last = month
            if (month > keys.destroyedThrough) result.getOrPut(month) { ArrayList() }.add(entry)
        }
        return result
    }

    private fun sealSegments(
        tag: ByteArray,
        peer: Secp256k1PublicKey,
        months: Map<Int, List<DmHistoryEntry>>,
    ): ByteArray {
        val monthKeys = months.keys.map { keys.live.getValue(it) }
        val inputs =
            months.values.mapIndexed { i, entries ->
                DmHistoryV2Codec.SealInput(monthKeys[i].keyId, DmHistoryFileCodec.encodePlain(peer, entries))
            }
        return try {
            DmHistoryV2Codec.encode(tag, ownerHash, inputs) { i, aad, plain ->
                // seal() puts the version byte in front of nonce and ciphertext
                aeadFor(monthKeys[i]).use { it.seal(EMPTY, DmHistoryV2Codec.VERSION, aad, plain) }.let {
                    it.copyOfRange(1, it.size)
                }
            }
        } finally {
            inputs.forEach { it.plain.fill(0) }
        }
    }

    private fun aeadFor(key: DmHistoryMonthKey): AtRestAead =
        synchronized(keyLock) {
            check(!keysClosed) { "the store is closed" }
            AtRestAead(key.key.copyOf(), random)
        }

    /** Whether [target] may be (over)written; a file that was never examined is moved out of the way first. */
    private fun prepareTarget(
        name: String,
        target: Path,
    ): Boolean {
        if (Files.notExists(target, LinkOption.NOFOLLOW_LINKS)) return true
        if (!Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS)) {
            blocked.add(name)
            return false
        }
        if (name in known) return true
        val usable =
            when (kindOf(target)) {
                FileKind.MISSING -> true
                FileKind.FOREIGN -> false
                FileKind.INVALID, FileKind.V1, FileKind.V2 -> moveAside(target)
            }
        if (!usable) blocked.add(name)
        return usable
    }

    private fun disable(cause: Exception): LoadResult {
        unusable()
        logger.warn { "DM history could not be read (${cause.javaClass.simpleName}); it is kept in memory only" }
        return LoadResult.ForeignDirectory
    }

    private fun unusable() {
        disabled = true
        // no retention run may delete anything from here on
        keysProblem = keysProblem ?: DmHistoryRetentionState.KEYS_UNREADABLE
        updateStatus()
    }

    private fun foreignDirectory(): LoadResult {
        unusable()
        logger.warn { "DM history belongs to another identity or format; it is left alone and not persisted" }
        return LoadResult.ForeignDirectory
    }

    private fun loadDirectory(): LoadResult {
        if (Files.notExists(directory, LinkOption.NOFOLLOW_LINKS)) {
            startClock(null)
            updateStatus()
            return LoadResult.Loaded(emptyList(), 0, 0, 0)
        }
        if (!Files.isDirectory(directory)) return foreignDirectory()
        val marker = directory.resolve(AtRestOwnerMarker.FILE_NAME)
        if (!Files.notExists(marker, LinkOption.NOFOLLOW_LINKS)) {
            val own =
                ownerMarker.isOwn(marker) {
                    logger.warn { "DM history owner marker could not be read (${it.javaClass.simpleName})" }
                }
            if (!own) return foreignDirectory()
            markerPresent = true
        }
        val keyLoad = keyFile.load()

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
        val kinds =
            names.associateWith { name ->
                try {
                    kindOf(directory.resolve(name))
                } catch (e: IOException) {
                    logger.warn { "a DM history file could not be read (${e.javaClass.simpleName})" }
                    FileKind.FOREIGN
                }
            }

        adoptKeys(keyLoad, hasSegmentedFiles = truncated || FileKind.V2 in kinds.values)
        val usableKeys = keysProblem == null
        if (usableKeys) {
            (temporary + directory.resolve(KEYS_TEMPORARY_NAME)).forEach { runCatching { Files.deleteIfExists(it) } }
            if (!keysPersisted && FileKind.V1 in kinds.values) startMigration()
        }

        val newest = PriorityQueue<Candidate>(compareBy { it.lastEpochSecond })
        var damaged = 0
        var foreign = 0
        var dropped = 0
        var unknownKeys = 0
        var notMigrated = 0

        fun offer(candidate: Candidate) {
            newest.add(candidate)
            if (!candidate.protected) known.add(candidate.name)
            if (newest.size > maxTrackedPeers) {
                val excess = newest.remove()
                if (excess.protected || !usableKeys) return
                known.remove(excess.name)
                runCatching { Files.delete(directory.resolve(excess.name)) }
                dropped++
            }
        }

        fun setAsideOrBlock(name: String) {
            if (moveAside(directory.resolve(name))) {
                damaged++
            } else {
                blocked.add(name)
                foreign++
            }
        }

        for (name in names) {
            val path = directory.resolve(name)
            val kind = kinds.getValue(name)
            // without the keys, version 2 files cannot even be judged
            if (kind == FileKind.V2 && !usableKeys) continue
            val tag = name.removeSuffix(FILE_SUFFIX).hexToByteArray()
            val content =
                try {
                    when (kind) {
                        FileKind.MISSING -> FileContent.Missing
                        FileKind.FOREIGN -> FileContent.Foreign
                        FileKind.INVALID -> FileContent.Invalid
                        FileKind.V1 -> readLegacyFile(path, tag)
                        FileKind.V2 -> readSegmentedFile(path, tag)
                    }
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
                FileContent.Invalid -> setAsideOrBlock(name)
                is FileContent.Valid -> {
                    val month = legacyMonth(content.history.entries)
                    if (usableKeys && !migrate(path, tag, content.history, month)) notMigrated++
                    offer(Candidate(name, content.history.entries.map { month to it }, protected = false))
                }
                is FileContent.Segmented -> {
                    if (content.unknown > 0) {
                        blocked.add(name)
                        unknownKeys += content.unknown
                    }
                    if (content.entries.isNotEmpty()) {
                        offer(Candidate(name, content.entries, protected = content.unknown > 0))
                    } else if (content.unknown == 0) {
                        // only destroyed months: the file goes with the first retention run
                        known.add(name)
                        pendingDelete.add(name)
                    }
                }
            }
        }
        if (usableKeys && !markerPresent && names.isNotEmpty()) {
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
        if (unknownKeys > 0) {
            logger.warn { "DM history: $unknownKeys segment(s) name an unknown key; their files are left alone" }
        }
        if (notMigrated > 0) {
            logger.warn { "DM history: $notMigrated file(s) of the old format could not be migrated yet" }
        }
        updateStatus()
        val segmented = newest.map { it.entries }
        return LoadResult.Loaded(
            segmented.map { entries -> entries.map { it.second } },
            damaged,
            foreign,
            dropped,
            segmented,
        )
    }

    private fun adoptKeys(
        load: KeyFileLoad,
        hasSegmentedFiles: Boolean,
    ) {
        keysProblem =
            when (load) {
                is KeyFileLoad.Loaded -> null
                KeyFileLoad.Missing -> if (hasSegmentedFiles) DmHistoryRetentionState.KEYS_MISSING else null
                KeyFileLoad.Invalid -> {
                    if (!keyFile.moveAside()) logger.warn { "the DM history key file could not be set aside" }
                    DmHistoryRetentionState.KEYS_UNREADABLE
                }
                KeyFileLoad.NewerFormat -> DmHistoryRetentionState.KEYS_NEWER_FORMAT
                KeyFileLoad.NotRegular -> DmHistoryRetentionState.KEYS_UNREADABLE
                is KeyFileLoad.Unreadable -> DmHistoryRetentionState.KEYS_UNREADABLE
            }
        startClock((load as? KeyFileLoad.Loaded)?.state)
        keysProblem?.let {
            disabled = true
            logger.warn { "DM history keys are unusable (${it.wire}); nothing is saved or deleted" }
        }
    }

    private fun startClock(loadedKeys: DmHistoryKeyState?) {
        val initial = loadedKeys?.guard ?: GuardState(maxOf(wallClock(), minPlausibleEpochSecond))
        guard = DmHistoryClockGuard(wallClock, monoClock, minPlausibleEpochSecond, initial)
        keys = loadedKeys ?: DmHistoryKeyState(initial, lastRetentionDays = retentionDays)
        keysPersisted = loadedKeys != null
        destroyedThrough = keys.destroyedThrough
    }

    /** The history from before the update counts as stored now. The key is saved before anything is rewritten. */
    private fun startMigration() {
        val month = storageMonth()
        keys = keys.copy(migrationMonth = month)
        try {
            ensureMonthKey(month)
        } catch (e: IOException) {
            logger.warn { "DM history keys could not be written (${e.javaClass.simpleName})" }
        }
    }

    /**
     * The month the entries of a version 1 file count as stored in: the month of the update, or a later one if the
     * file has newer entries (written by an older version after a downgrade), never later than the wall clock says.
     * The current month if that one is already destroyed. Deliberately not held back by a clock pause, which would
     * only delete such entries too early.
     */
    private fun legacyMonth(entries: List<DmHistoryEntry>): Int {
        val current = storageMonth()
        val base = if (keys.migrationMonth >= 0) keys.migrationMonth else current
        val latest = maxOf(current, DmHistoryMonth.of(maxOf(wallClock(), minPlausibleEpochSecond)).index)
        val newest = DmHistoryMonth.of(entries.maxOf { it.epochSecond }).index
        val month = maxOf(base, minOf(newest, latest))
        return if (month > keys.destroyedThrough) month else current
    }

    /** Rewrites a version 1 file as version 2, replacing it only after the new content was read back. */
    private fun migrate(
        path: Path,
        tag: ByteArray,
        history: DecodedPeerHistory,
        month: Int,
    ): Boolean =
        try {
            ensureMonthKey(month)
            val content = sealSegments(tag, history.peer, mapOf(month to history.entries))
            val expected = DmHistoryFileCodec.encodePlain(history.peer, history.entries)
            try {
                AtRestFiles.writeAtomically(
                    path,
                    content,
                    "DM history",
                    path.resolveSibling(path.fileName.toString() + ".tmp"),
                ) { written ->
                    migrationHook?.invoke(written)
                    verify(written, tag, expected)
                }
            } finally {
                expected.fill(0)
            }
            true
        } catch (e: Exception) {
            logger.warn { "a DM history file could not be migrated (${e.javaClass.simpleName})" }
            false
        }

    private fun verify(
        written: Path,
        tag: ByteArray,
        expected: ByteArray,
    ) {
        val content = readSegmentedFile(written, tag) as? FileContent.Segmented
        check(content != null && content.unknown == 0 && content.entries.isNotEmpty()) { "read back failed" }
        val entries = content.entries.map { it.second }
        val actual = DmHistoryFileCodec.encodePlain(entries.first().peer, entries)
        try {
            check(actual.contentEquals(expected)) { "read back differs" }
        } finally {
            actual.fill(0)
        }
    }

    /** The format of the file at [path], from its attributes and first bytes. */
    private fun kindOf(path: Path): FileKind {
        val attributes =
            try {
                Files.readAttributes(path, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
            } catch (_: NoSuchFileException) {
                return FileKind.MISSING
            }
        if (!attributes.isRegularFile) return FileKind.FOREIGN
        if (attributes.size() > maxOf(maxFileBytes, maxSegmentedFileBytes)) return FileKind.INVALID
        val head = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS).use { it.readNBytes(FILE_MAGIC.size + 1) }
        return when {
            head.size <= FILE_MAGIC.size || !head.startsWith(FILE_MAGIC) -> FileKind.INVALID
            head[FILE_MAGIC.size] == VERSION -> FileKind.V1
            head[FILE_MAGIC.size] == DmHistoryV2Codec.VERSION -> FileKind.V2
            else -> FileKind.FOREIGN
        }
    }

    private fun readLegacyFile(
        path: Path,
        tag: ByteArray,
    ): FileContent {
        val bytes = AtRestFiles.readBounded(path, maxFileBytes) ?: return FileContent.Invalid
        val plain = aead.open(bytes, HEADER_BYTES, fileAad(tag)) ?: return FileContent.Invalid
        return try {
            FileContent.Valid(DmHistoryFileCodec.decodePlain(plain, tag, ::tagFor, maxHistoryPerPeer))
        } catch (_: MalformedDmHistoryException) {
            FileContent.Invalid
        } finally {
            plain.fill(0)
        }
    }

    /**
     * Segments of destroyed months are skipped, segments of unknown keys counted. A segment of a live key that does
     * not authenticate or decode makes the whole file invalid.
     */
    private fun readSegmentedFile(
        path: Path,
        tag: ByteArray,
    ): FileContent {
        val bytes = AtRestFiles.readBounded(path, maxSegmentedFileBytes) ?: return FileContent.Invalid
        val entries = ArrayList<Pair<Int, DmHistoryEntry>>()
        var unknown = 0
        var previous = -1
        try {
            for (segment in DmHistoryV2Codec.decode(bytes, tag, ownerHash, maxHistoryPerPeer)) {
                val live = keys.live.entries.firstOrNull { it.value.keyId.contentEquals(segment.keyId) }
                val month =
                    live?.key
                        ?: keys.destroyed.entries
                            .firstOrNull { it.value.contentEquals(segment.keyId) }
                            ?.key
                if (month == null) {
                    unknown++
                    continue
                }
                if (month <= previous) return FileContent.Invalid
                previous = month
                if (live == null) continue
                val plain =
                    aeadFor(live.value).use { it.open(segment.sealed, AtRestAead.NONCE_LENGTH, segment.aad) }
                        ?: return FileContent.Invalid
                try {
                    DmHistoryFileCodec
                        .decodePlain(plain, tag, ::tagFor, maxHistoryPerPeer)
                        .entries
                        .forEach { entries.add(month to it) }
                } finally {
                    plain.fill(0)
                }
                if (entries.size > maxHistoryPerPeer) return FileContent.Invalid
            }
        } catch (_: MalformedDmHistoryException) {
            return FileContent.Invalid
        }
        return FileContent.Segmented(entries, unknown)
    }

    private fun moveAside(path: Path): Boolean {
        val moved =
            AtRestFiles.moveAside(path) {
                logger.warn { "a DM history file could not be set aside (${it.javaClass.simpleName})" }
            }
        if (moved) setAside.incrementAndGet()
        return moved
    }

    private fun fileAad(tag: ByteArray): ByteArray = FILE_MAGIC + byteArrayOf(VERSION) + ownerHash + tag

    private fun writeMarker() {
        ensureDirectory()
        ownerMarker.write(directory, "DM history")
        markerPresent = true
    }

    private fun ensureDirectory() = AtRestFiles.ensureOwnerOnlyDirectory(directory, "DM history")

    companion object {
        /**
         * Loads [directory] into the empty [store] (with that store's caps) and persists its changes from now on.
         */
        fun openAndRestore(
            directory: Path,
            identity: DualKeyIdentity,
            store: DmStore,
        ): EncryptedFileDmHistoryStore = openAndRestore(directory, identity, store, DmHistoryRetention.DEFAULT, null)

        /** [openAndRestore] with a [retention]; [timeAnchor] is only asked while a clock pause lasts. */
        fun openAndRestore(
            directory: Path,
            identity: DualKeyIdentity,
            store: DmStore,
            retention: DmHistoryRetention,
            timeAnchor: DmHistoryTimeAnchor?,
            wallClock: () -> Long = { Instant.now().epochSecond },
            monoClock: () -> Long = System::nanoTime,
        ): EncryptedFileDmHistoryStore {
            val history =
                EncryptedFileDmHistoryStore(
                    directory,
                    identity,
                    store.maxHistoryPerPeer,
                    store.maxTrackedPeers,
                    store.maxHistoryBytesPerPeer,
                    retention = retention,
                    wallClock = wallClock,
                    monoClock = monoClock,
                    timeAnchor = timeAnchor,
                )
            val result = history.load()
            if (result is LoadResult.Loaded) store.restoreSegmented(result.segmented)
            history.bind(store)
            return history
        }

        private fun newWriter(): ScheduledExecutorService =
            ScheduledThreadPoolExecutor(1) { task ->
                Thread(task, "lapis-dm-history-writer").apply { isDaemon = true }
            }.apply { removeOnCancelPolicy = true }

        private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

        private fun ByteArray.startsWith(prefix: ByteArray): Boolean =
            size >= prefix.size && prefix.indices.all { this[it] == prefix[it] }
    }
}
