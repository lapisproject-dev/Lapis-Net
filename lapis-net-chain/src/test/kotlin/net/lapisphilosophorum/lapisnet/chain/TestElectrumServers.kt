package net.lapisphilosophorum.lapisnet.chain

import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CopyOnWriteArrayList
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import kotlin.concurrent.thread

internal fun electrumResult(
    id: Int,
    json: String,
) = "{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":$json}"

/** Answers each request line with whatever [respond] returns for `(id, method)`; `server.version` is built in. */
internal fun serveElectrumLines(
    client: Socket,
    methods: MutableList<String>,
    respond: (Int, String) -> String?,
) {
    val reader = client.getInputStream().bufferedReader()
    while (true) {
        val line = reader.readLine() ?: return
        val id = Regex("\"id\":(\\d+)").find(line)!!.groupValues[1].toInt()
        val method = Regex("\"method\":\"([^\"]+)\"").find(line)!!.groupValues[1]
        methods.add(method)
        val answer =
            if (method ==
                "server.version"
            ) {
                electrumResult(id, "[\"fake\",\"1.4\"]")
            } else {
                respond(id, method) ?: continue
            }
        client.getOutputStream().write((answer + "\n").toByteArray())
        client.getOutputStream().flush()
    }
}

internal val TIP_ANSWER: (Int, String) -> String? = { id, _ -> electrumResult(id, "{\"height\":7}") }

/** A loopback Electrum server over TLS (own certificate) or, with [cert] null, over plain text. */
internal class TestElectrumServer(
    cert: TestCert?,
    enabledProtocols: List<String> = listOf("TLSv1.3", "TLSv1.2"),
    private val respond: (Int, String) -> String? = TIP_ANSWER,
) : AutoCloseable {
    private val socket: ServerSocket =
        if (cert == null) {
            ServerSocket(0, 10, InetAddress.getLoopbackAddress())
        } else {
            val context =
                SSLContext
                    .getInstance(
                        "TLS",
                    ).also { it.init(cert.keyManagerFactory().keyManagers, null, null) }
            context.serverSocketFactory.createServerSocket(0, 10, InetAddress.getLoopbackAddress()).also {
                (it as javax.net.ssl.SSLServerSocket).enabledProtocols = enabledProtocols.toTypedArray()
            }
        }
    private val open = CopyOnWriteArrayList<Socket>()

    /** Every request method the server received (an empty list proves that no byte of application data arrived). */
    val methods = CopyOnWriteArrayList<String>()

    /** The negotiated protocol of every completed handshake. */
    val protocols = CopyOnWriteArrayList<String>()
    val port: Int get() = socket.localPort

    init {
        thread(isDaemon = true) {
            while (!socket.isClosed) {
                val client = runCatching { socket.accept() }.getOrNull() ?: break
                open.add(client)
                thread(isDaemon = true) {
                    runCatching {
                        if (client is SSLSocket) {
                            client.startHandshake()
                            protocols.add(client.session.protocol)
                        }
                        serveElectrumLines(client, methods, respond)
                    }
                }
            }
        }
    }

    override fun close() {
        socket.close()
        open.forEach { runCatching { it.close() } }
    }
}

/** A raw loopback server that runs [script] on every accepted connection, for hand-made hostile TLS behaviour. */
internal class ScriptedServer(
    private val script: (Socket) -> Unit,
) : AutoCloseable {
    private val socket = ServerSocket(0, 10, InetAddress.getLoopbackAddress())
    private val open = CopyOnWriteArrayList<Socket>()
    val port: Int get() = socket.localPort

    init {
        thread(isDaemon = true) {
            while (!socket.isClosed) {
                val client = runCatching { socket.accept() }.getOrNull() ?: break
                open.add(client)
                thread(isDaemon = true) { runCatching { script(client) } }
            }
        }
    }

    override fun close() {
        socket.close()
        open.forEach { runCatching { it.close() } }
    }
}

/** What a [TestSocks5Server] does with a connection. */
internal enum class SocksMode { OK, REFUSE_REPLY, REQUIRE_AUTH, GARBAGE, CLOSED, BAD_VERSION, BAD_ATYP, ZERO_DOMAIN }

/** One CONNECT request as the proxy saw it. */
internal data class SocksRequest(
    val atyp: Int,
    val host: String,
    val port: Int,
)

/**
 * A real RFC 1928 relay on loopback. Names are resolved ONLY through [resolver] (name to a loopback port), never by
 * DNS, so a `.invalid` or `.onion` name proves that the client handed the name over unresolved.
 */
internal class TestSocks5Server(
    private val resolver: Map<String, Int> = emptyMap(),
    private val mode: SocksMode = SocksMode.OK,
) : AutoCloseable {
    private val socket = ServerSocket(0, 10, InetAddress.getLoopbackAddress())
    private val open = CopyOnWriteArrayList<Socket>()
    val requests = CopyOnWriteArrayList<SocksRequest>()
    val offeredMethods = CopyOnWriteArrayList<List<Int>>()
    val port: Int get() = socket.localPort

    init {
        thread(isDaemon = true) {
            while (!socket.isClosed) {
                val client = runCatching { socket.accept() }.getOrNull() ?: break
                open.add(client)
                thread(isDaemon = true) { runCatching { handle(client) } }
            }
        }
    }

    private fun handle(client: Socket) {
        val input = client.getInputStream()
        val out = client.getOutputStream()
        if (mode == SocksMode.CLOSED) return client.close()
        val greeting = readN(input, 2)
        offeredMethods.add(readN(input, greeting[1].toInt()).map { it.toInt() and 0xFF })
        when (mode) {
            SocksMode.REQUIRE_AUTH -> return out.write(byteArrayOf(5, 0xFF.toByte())).also { out.flush() }
            SocksMode.GARBAGE -> return out.write(byteArrayOf(0x16, 0x03, 0x01, 0x00)).also { out.flush() }
            else -> out.write(byteArrayOf(5, 0))
        }
        out.flush()
        val head = readN(input, 4)
        val atyp = head[3].toInt()
        val host =
            when (atyp) {
                1 -> InetAddress.getByAddress(readN(input, 4)).hostAddress
                4 -> InetAddress.getByAddress(readN(input, 16)).hostAddress
                else -> String(readN(input, input.read()))
            }
        val portBytes = readN(input, 2)
        val port = ((portBytes[0].toInt() and 0xFF) shl 8) or (portBytes[1].toInt() and 0xFF)
        requests.add(SocksRequest(atyp, host, port))
        val ok = byteArrayOf(5, 0, 0, 1, 0, 0, 0, 0, 0, 0)
        when (mode) {
            SocksMode.REFUSE_REPLY -> return out.write(byteArrayOf(5, 5, 0, 1, 0, 0, 0, 0, 0, 0)).also { out.flush() }
            SocksMode.BAD_VERSION -> return out.write(byteArrayOf(4, 0, 0, 1, 0, 0, 0, 0, 0, 0)).also { out.flush() }
            SocksMode.BAD_ATYP -> return out.write(byteArrayOf(5, 0, 0, 9, 0, 0, 0, 0, 0, 0)).also { out.flush() }
            SocksMode.ZERO_DOMAIN -> return out.write(byteArrayOf(5, 0, 0, 3, 0)).also { out.flush() }
            else -> Unit
        }
        val targetPort = if (atyp == 3) resolver[host] else port
        if (targetPort == null) return out.write(byteArrayOf(5, 4, 0, 1, 0, 0, 0, 0, 0, 0)).also { out.flush() }
        val target = Socket(InetAddress.getLoopbackAddress(), targetPort)
        open.add(target)
        out.write(ok)
        out.flush()
        thread(isDaemon = true) { runCatching { pipe(target.getInputStream(), out) } }
        pipe(input, target.getOutputStream())
    }

    private fun pipe(
        from: InputStream,
        to: OutputStream,
    ) {
        val buffer = ByteArray(4096)
        while (true) {
            val n = from.read(buffer)
            if (n < 0) return
            to.write(buffer, 0, n)
            to.flush()
        }
    }

    private fun readN(
        input: InputStream,
        count: Int,
    ): ByteArray = input.readNBytes(count).also { if (it.size != count) throw IOException("short read") }

    override fun close() {
        socket.close()
        open.forEach { runCatching { it.close() } }
    }
}
