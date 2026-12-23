package net.lapisphilosophorum.lapisnet.chain

import java.io.IOException
import java.io.InputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.TimeUnit

/** A SOCKS5 negotiation that failed; [reply] is the proxy's REP code if it sent one. Never leads to a direct connection. */
internal class Socks5Exception(
    val reply: Int?,
    message: String,
) : IOException(message)

/**
 * A minimal RFC 1928 client: "no authentication" and CONNECT only. Host names (including `.onion`) always go to
 * the proxy unresolved (ATYP 3); only IP literals are sent as addresses. The JDK's own SOCKS support is not used,
 * because it may fall back to SOCKS4 and hides whether a name was resolved locally. There is no code path that
 * connects to the target directly.
 */
internal object Socks5Connector {
    private const val VERSION = 5
    private const val NO_AUTH = 0
    private const val CMD_CONNECT = 1
    private const val ATYP_IPV4 = 1
    private const val ATYP_DOMAIN = 3
    private const val ATYP_IPV6 = 4
    private const val MAX_DOMAIN = 255
    private const val IPV4_LENGTH = 4
    private const val IPV6_LENGTH = 16

    /**
     * Connects [raw] to the proxy (the proxy's own host name is resolved locally, it is not the target) and asks it
     * for [targetHost]:[targetPort]. Every step is bound by [deadlineNanos] (a [System.nanoTime] value).
     */
    fun connect(
        raw: Socket,
        proxy: SocksProxyConfig,
        targetHost: String,
        targetPort: Int,
        deadlineNanos: Long,
    ) {
        raw.connect(InetSocketAddress(proxy.host, proxy.port), remainingMillis(deadlineNanos))
        val input = raw.getInputStream()
        val out = raw.getOutputStream()
        out.write(byteArrayOf(VERSION.toByte(), 1, NO_AUTH.toByte()))
        out.flush()
        val choice = readExactly(raw, input, 2, deadlineNanos)
        if (choice[0].toInt() != VERSION || choice[1].toInt() != NO_AUTH) {
            throw Socks5Exception(null, "SOCKS proxy does not accept an unauthenticated connection")
        }
        out.write(request(targetHost, targetPort))
        out.flush()
        val head = readExactly(raw, input, 4, deadlineNanos)
        if (head[0].toInt() != VERSION) throw Socks5Exception(null, "malformed SOCKS reply")
        val reply = head[1].toInt() and 0xFF
        if (reply != 0) throw Socks5Exception(reply, "SOCKS proxy refused the connection (reply $reply)")
        val boundLength =
            when (head[3].toInt()) {
                ATYP_IPV4 -> IPV4_LENGTH
                ATYP_IPV6 -> IPV6_LENGTH
                ATYP_DOMAIN -> {
                    val length = readExactly(raw, input, 1, deadlineNanos)[0].toInt() and 0xFF
                    if (length == 0) throw Socks5Exception(null, "malformed SOCKS reply")
                    length
                }
                else -> throw Socks5Exception(null, "malformed SOCKS reply")
            }
        readExactly(raw, input, boundLength + 2, deadlineNanos) // BND.ADDR + BND.PORT, bounded by the ATYP
    }

    internal fun request(
        host: String,
        port: Int,
    ): ByteArray {
        val address: ByteArray?
        val atyp: Int
        val literal = literalOrNull(host)
        if (literal != null) {
            address = literal.address
            atyp = if (address.size == IPV4_LENGTH) ATYP_IPV4 else ATYP_IPV6
        } else {
            val name = host.toByteArray(Charsets.US_ASCII)
            if (name.size !in 1..MAX_DOMAIN || host.any { it.code !in 0x21..0x7E }) {
                throw Socks5Exception(null, "host name is not usable for SOCKS")
            }
            address = byteArrayOf(name.size.toByte()) + name
            atyp = ATYP_DOMAIN
        }
        return byteArrayOf(VERSION.toByte(), CMD_CONNECT.toByte(), 0, atyp.toByte()) +
            address +
            byteArrayOf((port shr 8).toByte(), port.toByte())
    }

    /** `InetAddress.ofLiteral` never queries a resolver, and rejects everything that is not an IP literal. */
    private fun literalOrNull(host: String): InetAddress? =
        if (':' in host || host.all { it in '0'..'9' || it == '.' }) {
            try {
                InetAddress.ofLiteral(host)
            } catch (e: IllegalArgumentException) {
                null
            }
        } else {
            null
        }

    private fun remainingMillis(deadlineNanos: Long): Int {
        val ms = TimeUnit.NANOSECONDS.toMillis(deadlineNanos - System.nanoTime())
        if (ms <= 0) throw SocketTimeoutException("connect deadline exceeded")
        return ms.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
    }

    private fun readExactly(
        raw: Socket,
        input: InputStream,
        count: Int,
        deadlineNanos: Long,
    ): ByteArray {
        val buffer = ByteArray(count)
        var read = 0
        while (read < count) {
            raw.soTimeout = remainingMillis(deadlineNanos)
            val n = input.read(buffer, read, count - read)
            if (n < 0) throw Socks5Exception(null, "SOCKS proxy closed the connection")
            read += n
        }
        return buffer
    }
}
