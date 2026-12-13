package net.lapisphilosophorum.lapisnet.storage

import java.time.Duration

/**
 * Wave R3: how long a restart index keeps an entry, measured on the entry's own SIGNED timestamp (never on a local
 * arrival time, so no local clock decides what a signature says). Applied only while an index is restored at start-up
 * (see [restoreIndexFromManifest]); it changes nothing about live gossip validation and nothing in the wire format.
 *
 * @property maxAge entries older than this are dropped; `null` means the entry type never expires
 * @property maxClockSkew how far an entry's timestamp may lie ahead of the local clock before the clock, not the
 *   entry, is treated as suspect (see [restoreIndexFromManifest]'s "effective now")
 * @property maxFutureOffset entries whose signed timestamp lies more than this ahead of the local clock are not
 *   restored (wave R4); `null` means a future timestamp never drops an entry. Default 24 hours
 */
data class IndexRetention(
    val maxAge: Duration?,
    val maxClockSkew: Duration = Duration.ofMinutes(5),
    val maxFutureOffset: Duration? = DEFAULT_MAX_FUTURE_OFFSET,
) {
    init {
        maxAge?.let { require(!it.isNegative && !it.isZero) { "maxAge must be positive" } }
        require(!maxClockSkew.isNegative) { "maxClockSkew must not be negative" }
        maxFutureOffset?.let {
            require(!it.isNegative && !it.isZero) { "maxFutureOffset must be positive" }
            require(it >= maxClockSkew) { "maxFutureOffset must not be smaller than maxClockSkew" }
        }
    }

    /**
     * `true` iff `now - signedTimestamp > maxAge`. Never throws. An entry at exactly [maxAge] is not expired, and an
     * entry whose timestamp is not in the past (a future timestamp, clock skew) is never expired; an entry stamped
     * more than [maxFutureOffset] ahead is handled by [isTooFarAhead] instead.
     */
    fun isExpired(
        signedTimestampSeconds: Long,
        nowSeconds: Long,
    ): Boolean {
        val limit = maxAge ?: return false
        if (signedTimestampSeconds >= nowSeconds) return false
        val age =
            try {
                Math.subtractExact(nowSeconds, signedTimestampSeconds)
            } catch (_: ArithmeticException) {
                return true // the timestamp is extremely far in the past
            }
        return age > limit.seconds
    }

    /**
     * `true` iff `signedTimestamp - now > maxFutureOffset`. Never throws. An entry exactly [maxFutureOffset] ahead is
     * not too far ahead, a timestamp that is not in the future never is, and a difference that overflows a `Long` is.
     */
    fun isTooFarAhead(
        signedTimestampSeconds: Long,
        nowSeconds: Long,
    ): Boolean {
        val limit = maxFutureOffset ?: return false
        if (signedTimestampSeconds <= nowSeconds) return false
        val ahead =
            try {
                Math.subtractExact(signedTimestampSeconds, nowSeconds)
            } catch (_: ArithmeticException) {
                return true // the timestamp is extremely far in the future
            }
        return ahead > limit.seconds
    }

    companion object {
        /**
         * How far ahead of the local clock a restored entry may be stamped, decision of the user 2026-12-13.
         * Declared first: the instances below use it as their constructor default.
         */
        val DEFAULT_MAX_FUTURE_OFFSET: Duration = Duration.ofHours(24)

        /** Never expires and never drops a future entry. */
        val NONE = IndexRetention(null, maxFutureOffset = null)

        /**
         * LTR weight decays 10 % per day; a record at the maximum initial value is below 1 msat after ~400.4 days.
         * 420 days, confirmed by the user (2026-12-13).
         */
        val LTR_DEFAULT = IndexRetention(Duration.ofDays(420))

        /** Karma votes do not decay; 730 days, confirmed by the user (2026-12-13). */
        val KARMA_DEFAULT = IndexRetention(Duration.ofDays(730))
    }
}
