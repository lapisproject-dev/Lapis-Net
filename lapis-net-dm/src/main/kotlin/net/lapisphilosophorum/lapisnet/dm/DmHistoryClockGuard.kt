package net.lapisphilosophorum.lapisnet.dm

import java.util.concurrent.atomic.AtomicLong
import kotlin.math.abs
import kotlin.math.max
import kotlin.math.min

/** A forward jump of the wall clock beyond the high-water mark by more than this pauses deletion. */
internal const val MAX_TRUSTED_FORWARD_SECONDS = 32 * SECONDS_PER_DAY

/** This much run time (not counting time the node was off) ends a pause. */
internal const val PAUSE_UPTIME_SECONDS = 72 * 3600L

/** The wall clock may fall this far behind the monotonic clock between two looks before it counts as set back. */
private const val CLOCK_CHANGE_TOLERANCE_SECONDS = 3600L

/** A chain time further than this from the wall clock keeps a pause going. */
private const val ANCHOR_TOLERANCE_SECONDS = 2 * SECONDS_PER_DAY

private const val NANOS_PER_SECOND = 1_000_000_000L

/** The persisted part of [DmHistoryClockGuard]. */
internal data class GuardState(
    /** The latest time this node believed. */
    val highWater: Long,
    val paused: Boolean = false,
    val pauseStartWall: Long = 0,
    val pauseLastWall: Long = 0,
    val pauseUptimeSeconds: Long = 0,
)

internal enum class PauseReason(
    val wire: String,
) {
    CLOCK_AHEAD("clock-ahead"),
    ANCHOR_MISMATCH("anchor-mismatch"),
    CLOCK_IMPLAUSIBLE("clock-implausible"),
}

/**
 * Decides which time the retention believes. A wall clock more than 32 days ahead of the high-water mark, or more
 * than 32 days ahead of where the monotonic clock says it should be since this process started (one jump or many
 * small ones added up), pauses deletion for 72 hours of run time. A wall clock before [minPlausibleEpochSecond]
 * deletes nothing at all. A chain time can only keep a pause going, never end it early and never cause a deletion.
 * Time the node was off cannot be measured, so every start believes up to 32 days beyond the high-water mark.
 *
 * [effectiveNow] takes no lock, so it may be called while other monitors are held.
 */
internal class DmHistoryClockGuard(
    private val wall: () -> Long,
    private val mono: () -> Long,
    private val minPlausibleEpochSecond: Long,
    initial: GuardState,
) {
    /** The wall clock showed [time] when the monotonic one showed [mono]. */
    private class Reference(
        val time: Long,
        val mono: Long,
    )

    private val highWater = AtomicLong(max(initial.highWater, minPlausibleEpochSecond))

    @Volatile private var pause = initial

    @Volatile private var anchor: Long? = null

    /** What the believed time is limited by. Set by the first [tick], moved only by a pause that ran its course. */
    @Volatile private var trusted: Reference? = null

    // guarded by this
    private var pauseReference: Reference? = null
    private var lastMono: Long? = null
    private var lastWall = 0L

    val paused: Boolean get() = pause.paused

    fun implausible(): Boolean = wall() < minPlausibleEpochSecond

    /** The wall clock if it is believable, else the high-water mark. Moves the high-water mark forward. */
    fun effectiveNow(): Long {
        val reference = trusted
        val now = wall()
        val mark = highWater.get()
        if (pause.paused || now > mark + MAX_TRUSTED_FORWARD_SECONDS || now < minPlausibleEpochSecond) return mark
        if (reference != null && beyond(reference, now, mono())) return mark
        return highWater.accumulateAndGet(now, ::max)
    }

    fun state(): GuardState = pause.copy(highWater = highWater.get())

    fun pauseReason(): PauseReason? =
        when {
            implausible() -> PauseReason.CLOCK_IMPLAUSIBLE
            !pause.paused -> null
            anchorDisagrees(anchor, wall()) -> PauseReason.ANCHOR_MISMATCH
            else -> PauseReason.CLOCK_AHEAD
        }

    /** By how many whole days the wall clock is ahead of what it is compared with, or `null`. */
    fun clockAheadDays(): Int? {
        val reference =
            when (pauseReason()) {
                PauseReason.CLOCK_AHEAD -> min(highWater.get(), expectedWall() ?: highWater.get())
                PauseReason.ANCHOR_MISMATCH -> anchor ?: return null
                else -> return null
            }
        return (abs(wall() - reference) / SECONDS_PER_DAY).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
    }

    fun pausedUptimeHours(): Int? = pause.takeIf { it.paused }?.let { (it.pauseUptimeSeconds / 3600).toInt() }

    /** One regular look at the clocks; [anchorEpochSecond] is the chain time if it was asked for. */
    @Synchronized
    fun tick(anchorEpochSecond: Long?): GuardState {
        val now = wall()
        val ticks = mono()
        val mark = highWater.get()
        var next = pause
        val previousTicks = lastMono
        var elapsed = 0L
        val setBack: Boolean
        if (previousTicks == null) {
            val plausible = now <= mark + MAX_TRUSTED_FORWARD_SECONDS
            trusted = Reference(if (plausible) max(now, mark) else mark, ticks)
            if (next.paused) pauseReference = Reference(now, ticks)
            setBack = next.paused && now < next.pauseLastWall - CLOCK_CHANGE_TOLERANCE_SECONDS
        } else {
            elapsed = runSeconds(previousTicks, ticks)
            setBack = isSetBack((now - lastWall) - elapsed)
        }
        lastMono = ticks
        lastWall = now
        val trustedNow = now <= mark + MAX_TRUSTED_FORWARD_SECONDS && !beyond(trusted, now, ticks)
        if (next.paused) {
            next =
                if (setBack || beyond(pauseReference, now, ticks)) {
                    if (trustedNow) unpaused(next) else pausedAt(next, now, ticks)
                } else {
                    next.copy(pauseUptimeSeconds = next.pauseUptimeSeconds + elapsed)
                }
        } else if (!trustedNow) {
            next = pausedAt(next, now, ticks)
        }
        anchor = if (next.paused) anchorEpochSecond else null
        if (next.paused) {
            next = next.copy(pauseLastWall = now)
            if (next.pauseUptimeSeconds >= PAUSE_UPTIME_SECONDS &&
                !anchorDisagrees(anchorEpochSecond, now) &&
                now >= minPlausibleEpochSecond
            ) {
                next = unpaused(next)
                trusted = Reference(now, ticks)
                highWater.accumulateAndGet(now, ::max)
            }
        }
        pause = next
        effectiveNow()
        return state()
    }

    /**
     * Adds the run time since the last look to a pause, for a node that stops before its next [tick]. Never ends the
     * pause. Returns whether there is something new to save.
     */
    @Synchronized
    fun countRunTime(): Boolean {
        val previousTicks = lastMono ?: return false
        if (!pause.paused) return false
        val now = wall()
        val ticks = mono()
        val elapsed = runSeconds(previousTicks, ticks)
        if (elapsed == 0L || isSetBack((now - lastWall) - elapsed) || beyond(pauseReference, now, ticks)) return false
        lastMono = ticks
        lastWall = now
        pause = pause.copy(pauseLastWall = now, pauseUptimeSeconds = pause.pauseUptimeSeconds + elapsed)
        return true
    }

    private fun runSeconds(
        from: Long,
        to: Long,
    ) = max((to - from) / NANOS_PER_SECOND, 0L)

    /** [drift] is how much further the wall clock moved than the monotonic one since the last look. */
    private fun isSetBack(drift: Long) = drift < -CLOCK_CHANGE_TOLERANCE_SECONDS

    /**
     * Whether [now] is more than 32 days ahead of what [reference] and the monotonic clock since then explain. The
     * monotonic clock stands still while the system is suspended, so time suspended adds up here as well.
     */
    private fun beyond(
        reference: Reference?,
        now: Long,
        ticks: Long,
    ) = reference != null &&
        now > reference.time + runSeconds(reference.mono, ticks) + MAX_TRUSTED_FORWARD_SECONDS

    private fun expectedWall(): Long? = trusted?.let { it.time + runSeconds(it.mono, mono()) }

    private fun anchorDisagrees(
        chainTime: Long?,
        now: Long,
    ): Boolean = chainTime != null && abs(chainTime - now) > ANCHOR_TOLERANCE_SECONDS

    private fun pausedAt(
        state: GuardState,
        now: Long,
        ticks: Long,
    ): GuardState {
        pauseReference = Reference(now, ticks)
        return state.copy(paused = true, pauseStartWall = now, pauseLastWall = now, pauseUptimeSeconds = 0)
    }

    private fun unpaused(state: GuardState) =
        state.copy(paused = false, pauseStartWall = 0, pauseLastWall = 0, pauseUptimeSeconds = 0)
}
