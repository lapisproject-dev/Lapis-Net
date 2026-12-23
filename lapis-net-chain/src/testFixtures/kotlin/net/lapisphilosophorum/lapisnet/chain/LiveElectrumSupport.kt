package net.lapisphilosophorum.lapisnet.chain

import io.kotest.core.annotation.Condition
import io.kotest.core.spec.Spec
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.atomic.AtomicInteger
import kotlin.reflect.KClass

/*
 * Helpers of the OPT-IN live Electrum suite (src/liveTest of lapis-net-chain, -karma and -virtus). Nothing in this
 * file opens a connection by itself: only the BoundedElectrumClient that [liveClient] wraps does, and only a spec that
 * is enabled by [LiveElectrum.enabled] ever calls it. Everything asked here is PUBLIC chain data of the test vectors
 * in LiveVectors.kt; nothing refers to the user, their keys or addresses.
 */

/** Object with the switches of the live suite. */
object LiveElectrum {
    /** `-Plapis.live.electrum=true` (Gradle sets the system property) or the environment variable. */
    val enabled: Boolean
        get() = System.getProperty("lapis.live.electrum") == "true" || System.getenv("LAPIS_LIVE_ELECTRUM") == "true"

    /** Extra opt-in of the vector search spec. */
    val discover: Boolean get() = System.getProperty("lapis.live.electrum.discover") == "true"

    /** Writes the answers of every call to `build/live-electrum/captured/` (the source of the offline fixtures). */
    val capture: Boolean get() = System.getProperty("lapis.live.electrum.capture") == "true"

    /** More than one second per server, whatever a caller does. */
    const val MIN_INTERVAL_MILLIS = 1_100L

    /** Plain TCP servers, at most [MAX_SERVERS]; the TLS endpoints of the same operators are [DEFAULT_TLS_SERVERS]. */
    private val DEFAULT_SERVERS =
        listOf(
            LiveServer(
                "electrs-esplora (electrum.blockstream.info)",
                ElectrumServerConfig("electrum.blockstream.info", 50001),
            ),
            LiveServer("ElectrumX 1.20.0 (bitcoin.lu.ke)", ElectrumServerConfig("bitcoin.lu.ke", 50001)),
            LiveServer("Fulcrum 2.1.3 (electrum.bitaroo.net)", ElectrumServerConfig("electrum.bitaroo.net", 50001)),
        )

    /** The same operators over TLS (system trust store, no pins); used by `LiveElectrumTlsSpec`. */
    val DEFAULT_TLS_SERVERS =
        listOf(
            LiveServer(
                "TLS electrum.blockstream.info",
                ElectrumServerConfig.parse("ssl://electrum.blockstream.info:50002"),
            ),
            LiveServer("TLS bitcoin.lu.ke", ElectrumServerConfig.parse("ssl://bitcoin.lu.ke:50002")),
            LiveServer("TLS electrum.bitaroo.net", ElectrumServerConfig.parse("ssl://electrum.bitaroo.net:50002")),
        )

    const val MAX_SERVERS = 3

    /** The servers of this run: the defaults, or `-Plapis.live.electrum.servers=host:port,host:port` (strictly parsed). */
    fun servers(): List<LiveServer> = parseServers(System.getProperty("lapis.live.electrum.servers")) ?: DEFAULT_SERVERS

    /** @throws IllegalArgumentException on anything but one to [MAX_SERVERS] well-formed server entries (`ssl://` too). */
    fun parseServers(spec: String?): List<LiveServer>? {
        if (spec.isNullOrBlank()) return null
        val entries = spec.split(',').map { it.trim() }
        require(entries.size in 1..MAX_SERVERS) { "1..$MAX_SERVERS servers expected" }
        return entries.map { entry ->
            LiveServer(entry, ElectrumServerConfig.parse(entry))
        }
    }

    /** Where `build/live-electrum` is (set by the Gradle task; falls back to the working directory). */
    fun reportDir(): Path = Path.of(System.getProperty("lapis.live.electrum.reportDir") ?: "build/live-electrum")

    val module: String get() = System.getProperty("lapis.live.electrum.module") ?: "unknown"
}

/** kotest gate of every live spec: `@EnabledIf(LiveElectrumGate::class)`, in addition to the Gradle task's `onlyIf`. */
class LiveElectrumGate : Condition {
    override fun evaluate(kclass: KClass<out Spec>): Boolean = LiveElectrum.enabled
}

class LiveServer(
    val label: String,
    val config: ElectrumServerConfig,
)

/** A hard budget of calls for the whole JVM; exhausting it is a bug of the test, never retried. */
class LiveRequestBudget(
    private val max: Int,
) {
    private val counter = AtomicInteger()
    val used: Int get() = counter.get()

    fun take(method: String) {
        if (counter.incrementAndGet() >
            max
        ) {
            throw LiveBudgetExhausted("live request budget of $max exhausted at $method")
        }
    }
}

/** Deliberately NOT an [ElectrumRpcException]: no verifier may swallow it as a lookup failure. */
class LiveBudgetExhausted(
    message: String,
) : RuntimeException(message)

/** Thread-safe log of every live call (what, where, outcome, time) and, on request, the captured answers. */
class LiveCallLog {
    private class Stat(
        var calls: Int = 0,
        var failures: Int = 0,
        var millis: Long = 0,
        val errors: MutableMap<String, Int> = sortedMapOf(),
    )

    private val lines = mutableListOf<String>()
    private val captured = mutableListOf<String>()
    private val stats = sortedMapOf<String, Stat>()
    private val silent = sortedSetOf<String>()

    @Synchronized
    fun record(
        server: String,
        method: String,
        args: String,
        outcome: String,
        millis: Long,
    ) {
        lines += "$server | $method($args) | $outcome | ${millis}ms"
        val stat = stats.getOrPut(server) { Stat() }
        stat.calls++
        stat.millis += millis
        if (outcome != "ok") {
            stat.failures++
            stat.errors.merge(outcome, 1, Int::plus)
        }
    }

    @Synchronized
    fun markDead(server: String) {
        silent += server
    }

    /** Labels of the servers that failed at the connection level during this run. */
    @Synchronized
    fun deadServers(): List<String> = silent.toList()

    @Synchronized
    fun capture(line: String) {
        captured += line
    }

    @Synchronized
    fun summary(): String =
        buildString {
            appendLine("--- live Electrum call log (${lines.size} calls) ---")
            lines.forEach { appendLine(it) }
            appendLine("--- per server ---")
            for ((server, stat) in stats) {
                appendLine(
                    "$server: ${stat.calls} calls, ${stat.failures} failures ${stat.errors}, ${stat.millis} ms in total",
                )
            }
            silent.forEach { appendLine("$it: DID NOT ANSWER (marked dead after a connection failure)") }
        }

    /** Writes the summary to `<reportDir>/<name>-report.txt` and, if asked for, the captured answers. */
    @Synchronized
    fun writeReport(name: String) {
        println(summary())
        val dir = LiveElectrum.reportDir()
        Files.createDirectories(dir)
        Files.writeString(dir.resolve("$name-report.txt"), summary())
        if (LiveElectrum.capture && captured.isNotEmpty()) {
            val capturedDir = dir.resolve("captured")
            Files.createDirectories(capturedDir)
            Files.writeString(capturedDir.resolve("$name.txt"), captured.joinToString("\n", postfix = "\n"))
        }
    }
}

/**
 * Wraps an [ElectrumRpc]: every call takes a token of the shared [budget], waits until [LiveElectrum.MIN_INTERVAL_MILLIS]
 * have passed since the previous call ended, is forwarded, and is logged (and captured, if asked for). After a
 * connection-level failure of a single-server client the server counts as dead and every further call fails at once
 * (no retry loop). A server's error answer (method not found, ...) does NOT kill it: differences between
 * implementations must stay visible.
 */
class ThrottledElectrumRpc(
    private val delegate: ElectrumRpc,
    val server: LiveServer,
    private val budget: LiveRequestBudget,
    private val log: LiveCallLog,
    /** `true` if [delegate] has only this one server (its connection failures are final). */
    private val singleServer: Boolean = true,
) : ElectrumRpc {
    private val throttleKey = "${server.config.host}:${server.config.port}"

    @Volatile
    private var dead = false

    val isDead: Boolean get() = dead

    private fun <T> run(
        method: String,
        args: String,
        capture: (T) -> String,
        block: () -> T,
    ): T {
        if (dead) throw ElectrumRpcException("live server marked dead")
        budget.take(method)
        synchronized(LAST_END) {
            val wait = (LAST_END[throttleKey] ?: 0L) + LiveElectrum.MIN_INTERVAL_MILLIS - System.currentTimeMillis()
            if (wait > 0) Thread.sleep(wait)
        }
        val started = System.currentTimeMillis()
        try {
            val result = block()
            log.record(server.label, method, args, "ok", System.currentTimeMillis() - started)
            if (LiveElectrum.capture) log.capture(capture(result))
            return result
        } catch (e: TxNotFoundException) {
            log.record(server.label, method, args, "TxNotFoundException", System.currentTimeMillis() - started)
            if (LiveElectrum.capture) log.capture("notfound $method $args")
            throw e
        } catch (e: ElectrumRpcException) {
            log.record(
                server.label,
                method,
                args,
                "${e.javaClass.simpleName}: ${e.message}",
                System.currentTimeMillis() - started,
            )
            val text = e.message.orEmpty()
            if ("none of the" in text || (singleServer && "connection failed" in text)) {
                dead = true
                log.markDead(server.label)
            }
            throw e
        } finally {
            synchronized(LAST_END) { LAST_END[throttleKey] = System.currentTimeMillis() }
        }
    }

    override fun scriptHashHistory(scriptHash: ByteArray): List<HistoryEntry> {
        val key = scriptHash.liveHex()
        return run("history", key, { RecordedFormat.history(key, it) }) { delegate.scriptHashHistory(scriptHash) }
    }

    override fun rawTransaction(txidInternal: ByteArray): ByteArray {
        val key = txidInternal.liveHex()
        return run("raw", key, { "raw $key ${it.liveHex()}" }) { delegate.rawTransaction(txidInternal) }
    }

    override fun transactionMerkle(
        txidInternal: ByteArray,
        height: Int,
    ): MerkleProof {
        val args = "${txidInternal.liveHex()} $height"
        return run("merkle", args, { RecordedFormat.merkle(txidInternal, height, it) }) {
            delegate.transactionMerkle(txidInternal, height)
        }
    }

    override fun coinbaseProof(height: Int): CoinbaseProof =
        run("coinbase", "$height", { RecordedFormat.coinbase(height, it) }) { delegate.coinbaseProof(height) }

    override fun blockHeaders(
        startHeight: Int,
        count: Int,
    ): List<ByteArray> =
        run("headers", "$startHeight $count", { RecordedFormat.headers(startHeight, count, it) }) {
            delegate.blockHeaders(startHeight, count)
        }

    override fun tipHeight(): Int = run("tip", "", { "tip $it" }) { delegate.tipHeight() }

    override fun dropConnection() = delegate.dropConnection()

    override fun cancelCurrentCall() = delegate.cancelCurrentCall()

    override fun beginJob(): Long = delegate.beginJob()

    override fun cancelJob(token: Long) = delegate.cancelJob(token)

    override val currentServerIndex: Int get() = delegate.currentServerIndex

    override fun close() = delegate.close()

    private companion object {
        /** When the last call to a server ended, shared by all wrappers of the JVM: specs run one after another. */
        val LAST_END = HashMap<String, Long>()
    }
}

/**
 * A client for one server, exactly as production builds it, behind the throttle. [maxHeaders] is 6 (the default of
 * `OnChainProofVerifier.create()` and `ElectrumTimeAnchorSource`) or 17 (`KarmaAnchorVerifier.create()`).
 */
fun liveClient(
    server: LiveServer,
    maxHeaders: Int = ElectrumLimits().maxHeaders,
    budget: LiveRequestBudget,
    log: LiveCallLog,
): ThrottledElectrumRpc =
    ThrottledElectrumRpc(
        BoundedElectrumClient(listOf(server.config), null, limits = ElectrumLimits(maxHeaders = maxHeaders)),
        server,
        budget,
        log,
    )

/** ONE client with all servers as failover, as `OnChainProofVerifier.create()` builds it, behind the throttle. */
fun liveFailoverClient(
    servers: List<LiveServer>,
    budget: LiveRequestBudget,
    log: LiveCallLog,
): ThrottledElectrumRpc =
    ThrottledElectrumRpc(
        BoundedElectrumClient(servers.map { it.config }, null),
        LiveServer("failover[" + servers.joinToString(",") { it.config.host } + "]", servers.first().config),
        budget,
        log,
        singleServer = false,
    )

fun ByteArray.liveHex(): String = joinToString("") { "%02x".format(it) }

fun String.liveUnhex(): ByteArray = ByteArray(length / 2) { i -> substring(2 * i, 2 * i + 2).toInt(16).toByte() }
