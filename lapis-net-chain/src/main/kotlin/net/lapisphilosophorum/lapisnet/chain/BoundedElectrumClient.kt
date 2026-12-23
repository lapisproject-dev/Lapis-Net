package net.lapisphilosophorum.lapisnet.chain

import io.github.oshai.kotlinlogging.KotlinLogging
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.time.Duration
import java.util.concurrent.TimeUnit

private val logger = KotlinLogging.logger {}

private const val TXID_SIZE = 32
private const val HEADER_SIZE = 80

/** The deepest JSON nesting any expected response has is 3; anything far beyond that is refused unparsed. */
private const val MAX_JSON_DEPTH = 8

/** Hard upper bounds on everything a server can send. Nothing beyond them is kept, no partial results. */
data class ElectrumLimits(
    val maxRawTxBytes: Int = 400_000,
    val maxMerkleDepth: Int = 32,
    val maxHistoryEntries: Int = 1_000,
    val maxHeaders: Int = 6,
    val maxLineBytes: Int = 1 shl 20,
    val maxSkippedLines: Int = 16,
)

/**
 * The one network transport for Electrum: line-based JSON-RPC over plain TCP or TLS, directly or through SOCKS5,
 * one call at a time.
 * The connection is opened on the first call (never by the constructor). Any I/O error, timeout or malformed
 * answer closes the connection, and the next call starts with the next server of [servers].
 *
 * With [socksProxy], host names are handed to the proxy unresolved: no local DNS query, and `.onion` works. Every
 * SOCKS failure is an error of that server: there is never a direct connection instead. A `.onion` server without a
 * proxy is refused before any name resolution. For `ssl://` servers see [ElectrumTls] (pin, host name check, no
 * fallback to plain text).
 */
class BoundedElectrumClient internal constructor(
    private val servers: List<ElectrumServerConfig>,
    private val socksProxy: SocksProxyConfig?,
    private val connectTimeout: Duration,
    private val readTimeout: Duration,
    private val limits: ElectrumLimits,
    private val tls: ElectrumTls,
) : ElectrumRpc {
    constructor(
        servers: List<ElectrumServerConfig>,
        socksProxy: SocksProxyConfig?,
        connectTimeout: Duration = Duration.ofSeconds(10),
        readTimeout: Duration = Duration.ofSeconds(15),
        limits: ElectrumLimits = ElectrumLimits(),
    ) : this(servers, socksProxy, connectTimeout, readTimeout, limits, ElectrumTls())

    private class Connection(
        val raw: Socket,
    ) {
        /** The socket the JSON lines go over: [raw], or the TLS socket layered on it. Replaced under `socketLock`. */
        @Volatile
        var socket: Socket = raw
        lateinit var input: InputStream

        /** The raw socket first: closing a TLS socket from another thread can block on its close_notify. */
        fun close() {
            runCatching { raw.close() }
            if (socket !== raw) runCatching { socket.close() }
        }
    }

    private val socketLock = Any()

    /** Guarded by [socketLock]; set before `connect`, so that another thread can abort a blocked connect. */
    private var connection: Connection? = null
    private var closed = false

    /**
     * Set by [cancelCurrentCall]; stops the connect loop of the call in flight. Sticky until [beginJob], so a
     * cancel that lands between two calls is not lost.
     */
    @Volatile
    private var cancelled = false
    private var jobToken = 0L
    private var nextServer = 0
    private var nextId = 0

    /** Index into the server list of the server the next (or current) call uses. */
    override val currentServerIndex: Int get() = synchronized(socketLock) { nextServer }

    @Synchronized
    override fun scriptHashHistory(scriptHash: ByteArray): List<HistoryEntry> {
        require(scriptHash.size == TXID_SIZE) { "scriptHash must be $TXID_SIZE bytes" }
        val result =
            call("blockchain.scripthash.get_history", buildJsonArray { add(JsonPrimitive(scriptHash.toHex())) })
        val entries = result as? JsonArray ?: malformed()
        if (entries.size > limits.maxHistoryEntries) {
            throw HistoryTooLargeException("script history exceeds ${limits.maxHistoryEntries} entries")
        }
        return entries.map { element ->
            val entry = element as? JsonObject ?: malformed()
            HistoryEntry(parseHex(entry.string("tx_hash"), TXID_SIZE).reversedArray(), entry.int("height"))
        }
    }

    @Synchronized
    override fun rawTransaction(txidInternal: ByteArray): ByteArray {
        val params = buildJsonArray { add(JsonPrimitive(displayHex(txidInternal))) }
        val result = call("blockchain.transaction.get", params, notFoundMeansTxNotFound = true)
        val hex = (result as? JsonPrimitive)?.takeIf { it.isString }?.content ?: malformed()
        if (hex.length > limits.maxRawTxBytes * 2 || hex.isEmpty() || hex.length % 2 != 0) malformed()
        return parseHex(hex, hex.length / 2)
    }

    @Synchronized
    override fun transactionMerkle(
        txidInternal: ByteArray,
        height: Int,
    ): MerkleProof {
        val params =
            buildJsonArray {
                add(JsonPrimitive(displayHex(txidInternal)))
                add(JsonPrimitive(height))
            }
        val result = call("blockchain.transaction.get_merkle", params) as? JsonObject ?: malformed()
        val branch = result["merkle"] as? JsonArray ?: malformed()
        if (branch.size > limits.maxMerkleDepth) malformed()
        val hashes =
            branch.map { element ->
                val hex = (element as? JsonPrimitive)?.takeIf { it.isString }?.content ?: malformed()
                parseHex(hex, TXID_SIZE).reversedArray()
            }
        val pos = result.int("pos")
        val blockHeight = result.int("block_height")
        if (pos < 0 || blockHeight < 0) malformed()
        return MerkleProof(blockHeight, pos, hashes)
    }

    @Synchronized
    override fun coinbaseProof(height: Int): CoinbaseProof {
        require(height >= 0) { "height must not be negative" }
        val params =
            buildJsonArray {
                add(JsonPrimitive(height))
                add(JsonPrimitive(0))
                add(JsonPrimitive(true))
            }
        val result = call("blockchain.transaction.id_from_pos", params) as? JsonObject ?: malformed()
        val branch = result["merkle"] as? JsonArray ?: malformed()
        if (branch.size > limits.maxMerkleDepth) malformed()
        val hashes =
            branch.map { element ->
                val hex = (element as? JsonPrimitive)?.takeIf { it.isString }?.content ?: malformed()
                parseHex(hex, TXID_SIZE).reversedArray()
            }
        return CoinbaseProof(parseHex(result.string("tx_hash"), TXID_SIZE).reversedArray(), hashes)
    }

    @Synchronized
    override fun blockHeaders(
        startHeight: Int,
        count: Int,
    ): List<ByteArray> {
        require(startHeight >= 0) { "startHeight must not be negative" }
        require(count in 1..limits.maxHeaders) { "count must be in 1..${limits.maxHeaders}" }
        val params =
            buildJsonArray {
                add(JsonPrimitive(startHeight))
                add(JsonPrimitive(count))
            }
        val result = call("blockchain.block.headers", params) as? JsonObject ?: malformed()
        val returned = result.int("count")
        if (returned !in 0..count) malformed()
        val hex = result.string("hex")
        if (hex.length != returned * HEADER_SIZE * 2) malformed()
        val bytes = if (returned == 0) ByteArray(0) else parseHex(hex, returned * HEADER_SIZE)
        return List(returned) { i -> bytes.copyOfRange(i * HEADER_SIZE, (i + 1) * HEADER_SIZE) }
    }

    @Synchronized
    override fun tipHeight(): Int {
        val result = call("blockchain.headers.subscribe", JsonArray(emptyList())) as? JsonObject ?: malformed()
        return result.int("height")
    }

    override fun dropConnection() {
        synchronized(socketLock) {
            val current = connection ?: return
            connection = null
            advance()
            current.close()
        }
    }

    override fun beginJob(): Long =
        synchronized(socketLock) {
            cancelled = false
            ++jobToken
        }

    override fun cancelJob(token: Long) {
        synchronized(socketLock) {
            // a watchdog of a finished job must not hit the next one
            if (token != jobToken) return
            cancelCurrentCall()
        }
    }

    override fun cancelCurrentCall() {
        cancelled = true
        dropConnection()
    }

    override fun close() {
        synchronized(socketLock) {
            closed = true
            connection?.close()
            connection = null
        }
    }

    private fun advance() {
        if (servers.isNotEmpty()) nextServer = (nextServer + 1) % servers.size
    }

    private fun malformed(): Nothing {
        dropConnection()
        throw ElectrumRpcException("malformed Electrum response")
    }

    private fun call(
        method: String,
        params: JsonArray,
        notFoundMeansTxNotFound: Boolean = false,
    ): JsonElement {
        val deadline = System.nanoTime() + readTimeout.toNanos()
        try {
            val current = connected()
            val response = withDeadlineWatchdog(current, deadline) { exchange(current, method, params, deadline) }
            val error = response["error"]
            if (error != null && error !is JsonNull) {
                if (notFoundMeansTxNotFound && looksLikeNotFound(error)) {
                    throw TxNotFoundException("Electrum server does not know the transaction")
                }
                dropConnection()
                throw ElectrumRpcException("Electrum server returned an error")
            }
            return response["result"] ?: malformed()
        } catch (e: IOException) {
            dropConnection()
            throw ElectrumRpcException("Electrum connection failed (${e.javaClass.simpleName})")
        }
    }

    /** ElectrumX and electrs word this differently, so both wordings are matched loosely. */
    private fun looksLikeNotFound(error: JsonElement): Boolean {
        val text = error.toString().lowercase()
        return "not found" in text ||
            "no such mempool or blockchain transaction" in text ||
            "missing transaction" in text
    }

    private fun connected(): Connection {
        synchronized(socketLock) {
            if (closed) throw ElectrumRpcException("Electrum client is closed")
            connection?.let { return it }
        }
        if (servers.isEmpty()) throw ElectrumRpcException("no Electrum server configured")
        repeat(servers.size) {
            if (cancelled) throw ElectrumRpcException("Electrum call was cancelled")
            val fresh =
                synchronized(socketLock) {
                    if (closed) throw ElectrumRpcException("Electrum client is closed")
                    Connection(Socket()).also { connection = it }
                }
            val server = servers[currentServerIndex]
            try {
                open(fresh, server)
                return fresh
            } catch (e: IOException) {
                logger.debug { "Electrum connect failed (${e.javaClass.simpleName}), trying the next server" }
                dropConnection()
                if (cancelled) throw ElectrumRpcException("Electrum call was cancelled")
            } catch (e: ElectrumRpcException) {
                logger.debug { "Electrum handshake failed, trying the next server" }
                dropConnection()
            }
        }
        throw ElectrumRpcException("none of the ${servers.size} configured Electrum server(s) is reachable")
    }

    private fun open(
        fresh: Connection,
        server: ElectrumServerConfig,
    ) {
        // TCP connect, SOCKS negotiation and TLS handshake share one deadline
        val connectDeadline = System.nanoTime() + connectTimeout.toNanos()
        if (socksProxy == null) {
            // never resolve a .onion name locally: it would leak to the DNS resolver
            if (server.isOnion) throw ElectrumRpcException(".onion Electrum server without a SOCKS proxy")
            val remaining = (connectDeadline - System.nanoTime()) / 1_000_000
            fresh.raw.connect(InetSocketAddress(server.host, server.port), remaining.toInt().coerceAtLeast(1))
        } else {
            Socks5Connector.connect(fresh.raw, socksProxy, server.host, server.port, connectDeadline)
        }
        if (server.transport == ElectrumTransport.SSL) {
            val secured = tls.wrap(fresh.raw, server, connectDeadline)
            synchronized(socketLock) {
                // closed or cancelled while the handshake ran: dropConnection() closed only the raw socket
                if (closed || connection !== fresh) {
                    runCatching { secured.close() }
                    throw IOException("connection was closed during the TLS handshake")
                }
                fresh.socket = secured
            }
        }
        fresh.input = BufferedInputStream(fresh.socket.getInputStream())
        val deadline = System.nanoTime() + readTimeout.toNanos()
        val version =
            withDeadlineWatchdog(fresh, deadline) {
                exchange(
                    fresh,
                    "server.version",
                    buildJsonArray {
                        add(JsonPrimitive("lapis-net"))
                        add(JsonPrimitive("1.4"))
                    },
                    deadline,
                )
            }
        val error = version["error"]
        if (error != null && error !is JsonNull) {
            throw ElectrumRpcException("Electrum server refused the protocol version")
        }
    }

    /**
     * `soTimeout` alone does not bound a call over TLS: one `read()` loops over the socket reads of a whole record and
     * each of them gets the full timeout, so a server dripping a record byte by byte would stall us. The watchdog
     * closes the raw socket at the deadline.
     */
    private fun <T> withDeadlineWatchdog(
        conn: Connection,
        deadline: Long,
        block: () -> T,
    ): T {
        val remaining = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime())
        if (remaining <= 0) throw java.net.SocketTimeoutException("Electrum call deadline exceeded")
        val watchdog =
            ElectrumTls.WATCHDOG.schedule(
                { runCatching { conn.raw.close() } },
                remaining,
                TimeUnit.MILLISECONDS,
            )
        try {
            return block()
        } finally {
            watchdog.cancel(false)
        }
    }

    private fun exchange(
        current: Connection,
        method: String,
        params: JsonArray,
        deadline: Long,
    ): JsonObject {
        val id = ++nextId
        val request =
            buildJsonObject {
                put("jsonrpc", "2.0")
                put("id", id)
                put("method", method)
                put("params", params)
            }
        val out = current.socket.getOutputStream()
        out.write((request.toString() + "\n").toByteArray(Charsets.UTF_8))
        out.flush()
        // Notifications (no id) and stale answers are skipped, but only a bounded number of them.
        repeat(limits.maxSkippedLines + 1) {
            val line = readLine(current, deadline)
            val response = parseObject(line)
            val responseId = (response["id"] as? JsonPrimitive)?.takeIf { !it.isString }?.content?.toIntOrNull()
            if (responseId == id) return response
        }
        throw IOException("no answer for the request")
    }

    /** Reads one line with a byte limit and an overall deadline (a server dripping bytes can not stall us). */
    private fun readLine(
        current: Connection,
        deadline: Long,
    ): ByteArray {
        val line = ByteArrayOutputStream()
        while (true) {
            if (current.input.available() == 0) {
                val remaining = (deadline - System.nanoTime()) / 1_000_000
                if (remaining <= 0) throw java.net.SocketTimeoutException("read timeout")
                current.socket.soTimeout = remaining.toInt().coerceAtLeast(1)
            } else if (System.nanoTime() > deadline) {
                throw java.net.SocketTimeoutException("read timeout")
            }
            val next = current.input.read()
            if (next < 0) throw IOException("connection closed")
            if (next == '\n'.code) return line.toByteArray()
            if (line.size() >= limits.maxLineBytes) throw IOException("response line too long")
            line.write(next)
        }
    }

    private fun parseObject(line: ByteArray): JsonObject {
        var depth = 0
        var inString = false
        var escaped = false
        for (byte in line) {
            val c = byte.toInt().toChar()
            when {
                escaped -> escaped = false
                inString && c == '\\' -> escaped = true
                c == '"' -> inString = !inString
                !inString && (c == '{' || c == '[') -> if (++depth > MAX_JSON_DEPTH) malformed()
                !inString && (c == '}' || c == ']') -> depth--
            }
        }
        return try {
            Json.parseToJsonElement(String(line, Charsets.UTF_8)) as? JsonObject ?: malformed()
        } catch (e: ElectrumRpcException) {
            throw e
        } catch (e: RuntimeException) {
            malformed()
        }
    }

    private fun JsonObject.string(name: String): String =
        (this[name] as? JsonPrimitive)?.takeIf { it.isString }?.content ?: malformed()

    private fun JsonObject.int(name: String): Int =
        (this[name] as? JsonPrimitive)?.takeIf { !it.isString }?.content?.toIntOrNull() ?: malformed()

    /** Strict: exactly [bytes] bytes of lower-case hex. */
    private fun parseHex(
        hex: String,
        bytes: Int,
    ): ByteArray {
        if (hex.length != bytes * 2 || hex.any { it !in '0'..'9' && it !in 'a'..'f' }) malformed()
        return ByteArray(bytes) { i ->
            ((Character.digit(hex[2 * i], 16) shl 4) or Character.digit(hex[2 * i + 1], 16)).toByte()
        }
    }

    private fun displayHex(txidInternal: ByteArray): String {
        require(txidInternal.size == TXID_SIZE) { "txid must be $TXID_SIZE bytes" }
        return txidInternal.reversedArray().toHex()
    }
}

private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }
