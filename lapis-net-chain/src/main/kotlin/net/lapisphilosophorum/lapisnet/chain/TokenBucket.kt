package net.lapisphilosophorum.lapisnet.chain

/** At most [capacity] calls in a burst, then [perSecond] calls per second. */
class TokenBucket(
    private val capacity: Int = 10,
    private val perSecond: Double = 1.0,
    private val clockMillis: () -> Long = System::currentTimeMillis,
) {
    private var tokens = capacity.toDouble()
    private var last = clockMillis()

    /** Takes a token and returns `0`, or returns how many milliseconds until one is available. */
    @Synchronized
    fun tryTake(): Long {
        val now = clockMillis()
        tokens = minOf(capacity.toDouble(), tokens + maxOf(0L, now - last) / 1000.0 * perSecond)
        last = now
        if (tokens >= 1.0) {
            tokens -= 1.0
            return 0
        }
        return Math.ceil((1.0 - tokens) / perSecond * 1000.0).toLong().coerceAtLeast(1)
    }
}
