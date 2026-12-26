package net.lapisphilosophorum.lapisnet.dm

import java.time.Instant
import java.time.LocalDate
import java.time.ZoneOffset

internal const val SECONDS_PER_DAY = 86_400L

// 2000-01-01T00:00:00Z .. 9999-12-31T23:59:59Z
private const val MIN_EPOCH_SECOND = 946_684_800L
private const val MAX_EPOCH_SECOND = 253_402_300_799L

/** A calendar month (UTC) as `year * 12 + (month - 1)`, for the years 2000..9999. */
@JvmInline
internal value class DmHistoryMonth(
    val index: Int,
) : Comparable<DmHistoryMonth> {
    init {
        require(index in MIN_INDEX..MAX_INDEX) { "month out of range" }
    }

    val startEpochSecond: Long get() = firstDay().atStartOfDay().toEpochSecond(ZoneOffset.UTC)

    val endExclusiveEpochSecond: Long get() = firstDay().plusMonths(1).atStartOfDay().toEpochSecond(ZoneOffset.UTC)

    /** `YYYY-MM`. */
    val label: String get() = "%04d-%02d".format(index / 12, index % 12 + 1)

    override fun compareTo(other: DmHistoryMonth): Int = index.compareTo(other.index)

    private fun firstDay(): LocalDate = LocalDate.of(index / 12, index % 12 + 1, 1)

    companion object {
        const val MIN_INDEX = 2000 * 12
        const val MAX_INDEX = 9999 * 12 + 11

        /** The month of [epochSecond], clamped to the supported years. */
        fun of(epochSecond: Long): DmHistoryMonth {
            val date =
                Instant
                    .ofEpochSecond(epochSecond.coerceIn(MIN_EPOCH_SECOND, MAX_EPOCH_SECOND))
                    .atZone(ZoneOffset.UTC)
            return DmHistoryMonth(date.year * 12 + date.monthValue - 1)
        }
    }
}

/** When months expire. Days are `0` for "never". */
internal object DmHistoryRetentionPolicy {
    /** A shortened retention only applies after this long. */
    const val SHORTENING_DELAY_SECONDS = 7 * SECONDS_PER_DAY

    class Change(
        val deferUntil: Long,
        val deferFromDays: Int,
    )

    /** The first moment at which [month] may be deleted. */
    fun expiresAt(
        month: DmHistoryMonth,
        days: Int,
    ): Long = month.endExclusiveEpochSecond + days * SECONDS_PER_DAY

    /** Those of [months] (indices) whose time is up, oldest first. */
    fun expiredMonths(
        months: Collection<Int>,
        effectiveNow: Long,
        effectiveDays: Int,
    ): List<Int> =
        if (effectiveDays == 0) {
            emptyList()
        } else {
            months.filter { expiresAt(DmHistoryMonth(it), effectiveDays) <= effectiveNow }.sorted()
        }

    fun effectiveDays(
        configuredDays: Int,
        deferUntil: Long,
        deferFromDays: Int,
        now: Long,
    ): Int = if (deferUntil >= 0 && now < deferUntil) deferFromDays else configuredDays

    /** What to remember when the configured retention differs from the one used last. */
    fun change(
        configuredDays: Int,
        lastDays: Int,
        deferUntil: Long,
        deferFromDays: Int,
        now: Long,
    ): Change {
        val previous = effectiveDays(lastDays, deferUntil, deferFromDays, now)
        val shorter = configuredDays != 0 && (previous == 0 || configuredDays < previous)
        return if (shorter) Change(now + SHORTENING_DELAY_SECONDS, previous) else Change(-1, 0)
    }
}
