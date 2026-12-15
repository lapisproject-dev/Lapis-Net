package net.lapisphilosophorum.lapisnet.storage.atrest

private const val NANOS_PER_SECOND = 1e9

/**
 * A token bucket for bytes written: it saves up at most [burst] and refills with [bytesPerSecond]. A cost larger than
 * [burst] passes once the bucket is full and overdraws it. Not thread-safe: use from one (writer) thread.
 */
class WriteBudgetBucket(
    private val bytesPerSecond: Long,
    private val burst: Long,
    private val nanoTime: () -> Long,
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
        if (tokens < minOf(cost, burst)) return false
        tokens -= cost
        return true
    }
}
