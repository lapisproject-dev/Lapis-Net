package net.lapisphilosophorum.lapisnet.dm

import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
import java.nio.file.Files
import java.nio.file.Path
import java.security.SecureRandom
import java.time.Duration
import java.time.LocalDate
import java.time.LocalTime
import java.time.ZoneOffset

internal const val DAY = 86_400L

internal fun at(
    date: String,
    time: String = "12:00:00",
): Long = LocalDate.parse(date).atTime(LocalTime.parse(time)).toEpochSecond(ZoneOffset.UTC)

/** A wall clock and a monotonic clock that only move when the test says so. */
internal class TestClock(
    @Volatile var wall: Long,
) {
    @Volatile var mono = 0L

    /** Time passes normally: both clocks move. */
    fun pass(seconds: Long) {
        wall += seconds
        mono += seconds * 1_000_000_000L
    }

    /** Only the wall clock is changed. */
    fun jump(seconds: Long) {
        wall += seconds
    }
}

internal class RetentionSession(
    val store: DmStore,
    val history: EncryptedFileDmHistoryStore,
    val result: EncryptedFileDmHistoryStore.LoadResult,
    val directory: Path,
    val clock: TestClock,
) {
    val status get() = history.retentionStatus()

    fun tick(anchor: Long? = null) = history.retentionTickNow(anchor)

    fun flush() = history.flushNow()

    fun say(
        peer: Secp256k1PublicKey,
        body: String,
    ) = store.recordOutbound(peer, DmContent(body), DmDeliveryState.SENT, epochSecond = clock.wall)

    fun bodies(peer: Secp256k1PublicKey) = store.historyFor(peer).map { it.content.body }

    fun fileOf(peer: Secp256k1PublicKey): Path =
        directory.resolve(history.tagFor(peer).joinToString("") { "%02x".format(it) } + ".dmh")

    /** Lets [days] pass in steps small enough never to look like a clock jump, with a run after each. */
    fun passDays(days: Int) {
        var left = days
        while (left > 0) {
            val step = minOf(left, 10)
            clock.pass(step * DAY)
            tick()
            left -= step
        }
    }

    /** Lets time pass up to [target] in the same way. */
    fun passTo(target: Long) {
        while (clock.wall < target) {
            clock.pass(minOf(target - clock.wall, 10 * DAY))
            tick()
        }
    }

    fun close() = history.close()
}

internal fun openRetention(
    directory: Path,
    identity: DualKeyIdentity,
    clock: TestClock,
    retention: DmHistoryRetention = DmHistoryRetention.DEFAULT,
    anchor: DmHistoryTimeAnchor? = null,
    floor: Long = at("2026-01-01"),
    random: SecureRandom = SecureRandom(),
): RetentionSession {
    val store = DmStore()
    val history =
        EncryptedFileDmHistoryStore(
            directory,
            identity,
            random = random,
            retention = retention,
            wallClock = { clock.wall },
            monoClock = { clock.mono },
            timeAnchor = anchor,
            minPlausibleEpochSecond = floor,
            retentionInterval = Duration.ofDays(365),
        )
    val result = history.load()
    if (result is EncryptedFileDmHistoryStore.LoadResult.Loaded) store.restoreSegmented(result.segmented)
    history.bind(store)
    history.awaitStartupTick()
    return RetentionSession(store, history, result, directory, clock)
}

internal fun newHistoryDirectory(): Path = Files.createTempDirectory("dm-retention").resolve("dm-history")

internal fun historyPeer(): Secp256k1PublicKey = Secp256k1KeyPair.generate().publicKey

/** How many month segments the version 2 file [file] has. */
internal fun segmentCount(file: Path): Int {
    val bytes = Files.readAllBytes(file)
    return ((bytes[5].toInt() and 0xFF) shl 8) or (bytes[6].toInt() and 0xFF)
}
