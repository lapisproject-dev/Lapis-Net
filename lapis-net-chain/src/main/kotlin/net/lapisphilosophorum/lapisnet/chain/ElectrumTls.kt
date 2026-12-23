package net.lapisphilosophorum.lapisnet.chain

import io.github.oshai.kotlinlogging.KotlinLogging
import java.io.IOException
import java.net.InetAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.KeyStore
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509ExtendedTrustManager

private val logger = KotlinLogging.logger {}

/**
 * Layers TLS over an already connected socket (direct or through SOCKS) for one Electrum connection.
 *
 * Trust: without a pin, the JDK's default trust store (cacerts, not the operating system's) and the host name check
 * ("HTTPS" endpoint identification, which includes IP SANs). With a pin, **only** the pin decides: the leaf must
 * match, and neither a CA chain nor the host name nor the validity period is required (self-signed Electrum
 * certificates are the norm). There is no switch that turns the check off, and no trust on first use. Only TLS 1.3
 * and 1.2 with forward-secret AEAD suites are enabled, and a failed handshake is an error: there is no fallback to
 * plain text.
 */
internal class ElectrumTls(
    private val trust: TrustSource = TrustSource.System,
) {
    /** [Custom] is a test seam only; nothing in the configuration can reach it. */
    internal sealed interface TrustSource {
        data object System : TrustSource

        class Custom(
            val factory: TrustManagerFactory,
        ) : TrustSource
    }

    private val systemTrust: Array<TrustManager> by lazy {
        TrustManagerFactory
            .getInstance(TrustManagerFactory.getDefaultAlgorithm())
            .also { it.init(null as KeyStore?) }
            .trustManagers
    }

    /** The handshake is bound by [deadlineNanos]; a failed attempt leaves [raw] closed or closable by the caller. */
    fun wrap(
        raw: Socket,
        server: ElectrumServerConfig,
        deadlineNanos: Long,
    ): SSLSocket {
        val managers: Array<TrustManager> =
            when {
                server.pin != null -> arrayOf(PinningTrustManager(server.pin))
                trust is TrustSource.Custom -> trust.factory.trustManagers
                else -> systemTrust
            }
        // a fresh context per connection: no session resumption that could link servers or Tor circuits
        val context = SSLContext.getInstance("TLS").also { it.init(null, managers, SecureRandom()) }
        val ssl = context.socketFactory.createSocket(raw, server.host, server.port, true) as SSLSocket
        try {
            configure(ssl, server)
            val remaining = TimeUnit.NANOSECONDS.toMillis(deadlineNanos - System.nanoTime())
            if (remaining <= 0) throw SocketTimeoutException("TLS handshake deadline exceeded")
            ssl.soTimeout = remaining.toInt()
            // soTimeout bounds one read, not a server that drips bytes: the watchdog closes the raw socket
            val watchdog = WATCHDOG.schedule({ runCatching { raw.close() } }, remaining, TimeUnit.MILLISECONDS)
            try {
                ssl.startHandshake()
            } finally {
                watchdog.cancel(false)
            }
            logger.debug { "TLS handshake done (${ssl.session.protocol})" }
        } catch (e: IOException) {
            logger.debug { "TLS handshake failed (${e.javaClass.simpleName})" }
            runCatching { raw.close() }
            throw e
        }
        return ssl
    }

    internal fun configure(
        socket: SSLSocket,
        server: ElectrumServerConfig,
    ) {
        val protocols = PROTOCOLS.filter { it in socket.supportedProtocols }
        if (protocols.isEmpty()) throw IOException("no usable TLS protocol")
        val suites = socket.supportedCipherSuites.filter { isAllowedSuite(it) }
        if (suites.isEmpty()) throw IOException("no usable TLS cipher suite")
        val params = socket.sslParameters
        params.protocols = protocols.toTypedArray()
        params.cipherSuites = suites.toTypedArray()
        // with a pin the pin alone decides; without one the JDK checks the host name against the certificate
        params.endpointIdentificationAlgorithm = if (server.pin == null) "HTTPS" else null
        if (!isIpLiteral(server.host)) {
            params.serverNames = listOf(SNIHostName(server.host))
        }
        socket.sslParameters = params
    }

    private fun isIpLiteral(host: String): Boolean =
        (':' in host || host.all { it in '0'..'9' || it == '.' }) &&
            runCatching { InetAddress.ofLiteral(host) }.isSuccess

    internal companion object {
        private val PROTOCOLS = listOf("TLSv1.3", "TLSv1.2")

        val WATCHDOG: ScheduledThreadPoolExecutor =
            ScheduledThreadPoolExecutor(1) { task ->
                Thread(task, "electrum-tls-watchdog").also { it.isDaemon = true }
            }.also { it.removeOnCancelPolicy = true }

        fun isAllowedSuite(name: String): Boolean =
            "NULL" !in name &&
                (
                    name.startsWith("TLS_AES_") ||
                        name.startsWith("TLS_CHACHA20_") ||
                        (name.startsWith("TLS_ECDHE_") && ("_GCM_" in name || "CHACHA20" in name))
                )
    }
}

/**
 * Accepts exactly the one leaf certificate named by [pin]. Extends [X509ExtendedTrustManager] so that the JDK does
 * not wrap it in its own algorithm-constraint and host-name checks. Never echoes a certificate.
 */
internal class PinningTrustManager(
    private val pin: CertificatePin,
) : X509ExtendedTrustManager() {
    override fun checkServerTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
    ) = verify(chain)

    override fun checkServerTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
        socket: Socket?,
    ) = verify(chain)

    override fun checkServerTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
        engine: SSLEngine?,
    ) = verify(chain)

    private fun verify(chain: Array<out X509Certificate>?) {
        val leaf = chain?.firstOrNull() ?: throw CertificateException("no server certificate")
        if (!pin.matches(leaf)) throw CertificateException("certificate pin mismatch")
    }

    override fun checkClientTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
    ): Unit = throw CertificateException("client certificates are not accepted")

    override fun checkClientTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
        socket: Socket?,
    ): Unit = throw CertificateException("client certificates are not accepted")

    override fun checkClientTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
        engine: SSLEngine?,
    ): Unit = throw CertificateException("client certificates are not accepted")

    override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
}
