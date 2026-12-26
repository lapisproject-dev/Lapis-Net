package net.lapisphilosophorum.lapisnet.dm

/** How long the direct message history is kept on disk and in memory. */
sealed interface DmHistoryRetention {
    /** Nothing is ever deleted; the keys are still rotated monthly. */
    data object Never : DmHistoryRetention

    /** A month is deleted [days] days after it ended. */
    data class Days(
        val days: Int,
    ) : DmHistoryRetention {
        init {
            require(days in MIN_DAYS..MAX_DAYS) { "retention days must be $MIN_DAYS..$MAX_DAYS" }
        }
    }

    companion object {
        const val MIN_DAYS = 30
        const val MAX_DAYS = 3650
        val DEFAULT: DmHistoryRetention = Days(90)

        /** `never` or a whole number of days in [MIN_DAYS]..[MAX_DAYS] (case and blanks ignored); else `null`. */
        fun parse(raw: String): DmHistoryRetention? {
            val value = raw.trim().lowercase()
            if (value == "never") return Never
            val days = value.toIntOrNull() ?: return null
            return if (days in MIN_DAYS..MAX_DAYS) Days(days) else null
        }
    }
}

/** The number of days, `0` standing for [DmHistoryRetention.Never]. */
internal val DmHistoryRetention.daysOrZero: Int
    get() =
        when (this) {
            DmHistoryRetention.Never -> 0
            is DmHistoryRetention.Days -> days
        }

/** The Bitcoin chain time, used only to keep a suspicious clock pause going. */
fun interface DmHistoryTimeAnchor {
    /** @throws Exception if the chain time is not available. */
    fun chainTimeEpochSecond(): Long
}

/** What the retention of the DM history is doing; [wire] is the value in the local API. */
enum class DmHistoryRetentionState(
    val wire: String,
) {
    ACTIVE("active"),
    NEVER("never"),
    PAUSED_CLOCK("paused-clock"),
    DEFERRED_CHANGE("deferred-change"),
    KEYS_UNREADABLE("keys-unreadable"),
    KEYS_MISSING("keys-missing"),
    KEYS_NEWER_FORMAT("keys-newer-format"),
    ;

    /** The history keys cannot be used: nothing is deleted and nothing is saved. */
    val keysUnusable: Boolean
        get() = this == KEYS_UNREADABLE || this == KEYS_MISSING || this == KEYS_NEWER_FORMAT
}

/** A snapshot for the local UI. Only numbers, dates and fixed identifiers. */
data class DmHistoryRetentionStatus(
    val state: DmHistoryRetentionState,
    /** `null` = never delete. */
    val retentionDays: Int? = null,
    /** `YYYY-MM` of the oldest month that will be deleted next. */
    val nextDeletionMonth: String? = null,
    /** `YYYY-MM-DD` (UTC): deletion happens at the first retention run on or after this day. */
    val nextDeletionDate: String? = null,
    /** `YYYY-MM` the history from before the update counts as stored in. */
    val migrationMonth: String? = null,
    val showNotice: Boolean = false,
    val pausedSinceUptimeHours: Int? = null,
    /** `clock-ahead`, `anchor-mismatch` or `clock-implausible`. */
    val pauseReason: String? = null,
    val clockAheadDays: Int? = null,
    /** `YYYY-MM-DD` until which the previous, longer retention still applies. */
    val deferredUntilDate: String? = null,
)
