package net.lapisphilosophorum.lapisnet.storage.integrity

import io.github.oshai.kotlinlogging.KotlinLogging
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import java.io.IOException
import java.nio.file.Path
import java.security.SecureRandom
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import kotlin.time.Duration
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.seconds

private val logger = KotlinLogging.logger {}

/** Relative to the data directory. */
const val ROLLBACK_WATERMARK_FILE: String = "integrity/rollback-watermark.bin"

private const val MAX_PLAUSIBLE_HEIGHT = 10_000_000
private val FINAL_CHECKPOINT_LIMIT = 10.seconds

/**
 * Detects that parts of the data directory went back to an earlier state (a sync tool, a partial restore, somebody
 * with write access but without the identity key). It only warns: nothing is deleted, repaired or refused. It does
 * NOT detect a restore of the whole directory including the watermark, a deleted watermark, or a state that no
 * checkpoint ever saw.
 *
 * Order matters: [checkBeforeOpen] before any store opens (stores rewrite files when loading), [close] after every
 * store has flushed. In between [start] records the node's own changes in checkpoints.
 */
class RollbackWatermarkService internal constructor(
    dataDirectory: Path,
    identity: DualKeyIdentity,
    locations: List<TrackedLocation>,
    private val checkpointInterval: Duration,
    private val tipRefreshInterval: Duration,
    limits: ScanLimits,
    random: SecureRandom,
) : AutoCloseable {
    constructor(
        dataDirectory: Path,
        identity: DualKeyIdentity,
        locations: List<TrackedLocation> = IntegrityLocations.DEFAULT,
        checkpointInterval: Duration = 60.seconds,
        tipRefreshInterval: Duration = 6.hours,
    ) : this(
        dataDirectory,
        identity,
        locations,
        checkpointInterval,
        tipRefreshInterval,
        ScanLimits(),
        SecureRandom(),
    )

    private val file =
        RollbackWatermarkFile(dataDirectory.resolve(ROLLBACK_WATERMARK_FILE), identity, random)
    private val scanner = DataDirectoryScanner(dataDirectory, locations, limits) { file.nameTag(it) }
    private val cache = ScanCache()

    /** Guards everything below except the volatile snapshot; never held over a network call. */
    private val lock = Any()

    /** `null` while there is nothing to maintain (not checked yet, or the file must not be written). */
    private var watermark: RollbackWatermark? = null
    private var persisted: RollbackWatermark? = null
    private var tipSource: ChainTipSource? = null
    private var tipSeenThisRun = false

    @Volatile private var executor: ScheduledExecutorService? = null

    @Volatile private var closed = false

    @Volatile private var snapshot = StorageIntegrityStatus(IntegrityState.DISABLED)

    fun status(): StorageIntegrityStatus = snapshot

    /** Compares the directory with the watermark and records the current state. Blocks while hashing; never throws. */
    fun checkBeforeOpen(): StorageIntegrityStatus =
        synchronized(lock) {
            if (!closed) {
                try {
                    check()
                } catch (e: Exception) {
                    watermark = null
                    snapshot = StorageIntegrityStatus(IntegrityState.DISABLED, anchor = snapshot.anchor)
                    logger.warn { "rollback check failed and is off (${e.javaClass.simpleName})" }
                }
            }
            snapshot
        }

    private fun check() {
        var state = IntegrityState.OK
        val previous =
            when (val load = file.load()) {
                is WatermarkLoad.Loaded -> load.watermark
                WatermarkLoad.Missing -> {
                    state = IntegrityState.BASELINE_NEW
                    null
                }
                WatermarkLoad.Invalid -> {
                    if (!file.moveAside()) return off(IntegrityState.DISABLED)
                    state = IntegrityState.WATERMARK_UNREADABLE
                    null
                }
                WatermarkLoad.NewerFormat -> return off(IntegrityState.WATERMARK_NEWER_FORMAT)
                WatermarkLoad.NotRegular -> return off(IntegrityState.DISABLED)
            }
        val outcome = RollbackDetector.compare(previous, scanner.scan(cache), judge = true)
        persisted = previous
        watermark = outcome.watermark
        val pending = outcome.watermark.pending
        snapshot =
            StorageIntegrityStatus(
                state = if (pending.any) IntegrityState.FINDING else state,
                older = pending.older,
                missing = pending.missing,
                reappeared = pending.reappeared,
                uncertain = outcome.uncertain,
                unknown = outcome.unknown,
                metadataOnly = outcome.metadataOnly,
                untracked = outcome.untracked,
                categories = pending.categories.map { it.id },
                previousStop =
                    when {
                        previous == null -> PreviousStop.UNKNOWN
                        previous.cleanShutdown -> PreviousStop.CLEAN
                        else -> PreviousStop.UNCLEAN
                    },
                anchor = snapshot.anchor,
                confirmedHeight = previous?.confirmedHeight?.takeIf { it >= 0 },
            )
        persist(outcome.watermark)
    }

    private fun off(state: IntegrityState) {
        watermark = null
        snapshot = StorageIntegrityStatus(state, anchor = snapshot.anchor)
    }

    /**
     * Before [start]. [source] is `null` if there is no anchor; [state] then says why ([AnchorState.NONE] or
     * [AnchorState.BLOCKED_BY_ANONYMITY]).
     */
    fun attachTipSource(
        source: ChainTipSource?,
        state: AnchorState = if (source != null) AnchorState.PENDING else AnchorState.NONE,
    ) {
        synchronized(lock) {
            tipSource = source
            snapshot = snapshot.copy(anchor = state)
        }
    }

    /** Logs the result (one line, counters only) and starts the checkpoints and the tip queries. Returns at once. */
    fun start() {
        synchronized(lock) {
            if (closed || executor != null) return
            logResult()
            if (watermark == null) return
            val pool =
                ScheduledThreadPoolExecutor(1) { task ->
                    Thread(task, "lapisnet-rollback-watermark").also { it.isDaemon = true }
                }
            val interval = checkpointInterval.inWholeMilliseconds
            pool.scheduleWithFixedDelay({ guarded { checkpoint() } }, interval, interval, TimeUnit.MILLISECONDS)
            if (tipSource != null) {
                pool.scheduleWithFixedDelay(
                    { guarded { refreshTip() } },
                    0,
                    tipRefreshInterval.inWholeMilliseconds,
                    TimeUnit.MILLISECONDS,
                )
            }
            executor = pool
        }
    }

    private fun logResult() {
        val s = snapshot
        val line = {
            "rollbackCheck state=${s.state.wire} tracked=${watermark?.entries?.size ?: 0} older=${s.older} " +
                "missing=${s.missing} reappeared=${s.reappeared} uncertain=${s.uncertain} unknown=${s.unknown} " +
                "metadataOnly=${s.metadataOnly} untracked=${s.untracked} previousStop=${s.previousStop.wire} " +
                "anchor=${s.anchor.wire}"
        }
        if (s.state == IntegrityState.OK || s.state == IntegrityState.BASELINE_NEW) {
            logger.info(line)
        } else {
            logger.warn(line)
        }
    }

    private fun guarded(block: () -> Unit) {
        try {
            block()
        } catch (e: Exception) {
            logger.warn { "rollback watermark task failed (${e.javaClass.simpleName})" }
        }
    }

    /** Records the node's own changes. Writes only if something changed. */
    internal fun checkpoint() {
        synchronized(lock) {
            if (!closed) record(clean = false, deadlineNanos = null)
        }
    }

    private fun record(
        clean: Boolean,
        deadlineNanos: Long?,
    ) {
        val current = watermark ?: return
        val scan = scanner.scan(cache, reuse = true, deadlineNanos = deadlineNanos)
        val merged = RollbackDetector.compare(current, scan, judge = false).watermark
        val next =
            merged.copy(
                cleanShutdown = clean,
                confirmedHeight = if (tipSeenThisRun) merged.maxTipSeen else merged.confirmedHeight,
            )
        watermark = next
        if (next != persisted) persist(next)
    }

    private fun persist(next: RollbackWatermark): Boolean =
        try {
            file.save(next)
            persisted = next
            true
        } catch (e: IOException) {
            logger.warn { "rollback watermark could not be written (${e.javaClass.simpleName})" }
            false
        }

    /** One query of the tip source; the network call runs without the lock. */
    internal fun refreshTip() {
        val source = synchronized(lock) { if (closed) null else tipSource } ?: return
        val height =
            try {
                source.currentTipHeight()
            } catch (e: Exception) {
                logger.info { "rollback check: chain tip not available (${e.javaClass.simpleName})" }
                null
            }
        synchronized(lock) {
            if (!closed) applyTip(height)
        }
    }

    private fun applyTip(height: Int?) {
        val current = watermark ?: return
        // a height below one seen before (or absurd) is ignored: the stored maximum never falls
        if (height == null || height !in 0..MAX_PLAUSIBLE_HEIGHT || height < current.maxTipSeen) {
            if (snapshot.anchor == AnchorState.PENDING) snapshot = snapshot.copy(anchor = AnchorState.FAILED)
            return
        }
        watermark = current.copy(maxTipSeen = height)
        tipSeenThisRun = true
        val s = snapshot
        // the age is that of this start, so later queries do not move it
        if (s.currentHeight != null) return
        val age = s.confirmedHeight?.let { height - it }?.takeIf { it >= 0 }
        snapshot =
            s.copy(
                anchor = AnchorState.AVAILABLE,
                currentHeight = height,
                ageBlocks = age,
                longOffline = age != null && age >= LONG_OFFLINE_BLOCKS,
            )
    }

    /** The user has seen the findings: clears them. The data is not touched. */
    fun acknowledge(): StorageIntegrityStatus =
        synchronized(lock) {
            val current = watermark
            if (!closed && current != null && persist(current.copy(pending = PendingFinding()))) {
                watermark = persisted
                snapshot =
                    snapshot.copy(
                        state = if (snapshot.state == IntegrityState.FINDING) IntegrityState.OK else snapshot.state,
                        older = 0,
                        missing = 0,
                        reappeared = 0,
                        categories = emptyList(),
                    )
            }
            snapshot
        }

    /** The final checkpoint, marked as a clean stop; then the keys are zeroised. Idempotent. */
    override fun close() {
        // without the lock and without interrupting: an in-flight query must not delay the stop
        executor?.shutdown()
        synchronized(lock) {
            if (closed) return
            closed = true
            executor?.shutdown()
            try {
                record(clean = true, deadlineNanos = System.nanoTime() + FINAL_CHECKPOINT_LIMIT.inWholeNanoseconds)
            } catch (e: Exception) {
                logger.warn { "final rollback checkpoint failed (${e.javaClass.simpleName})" }
            } finally {
                file.close()
            }
        }
    }

    override fun toString(): String = "RollbackWatermarkService(REDACTED)"
}
