package net.lapisphilosophorum.lapisnet.chain

import java.security.MessageDigest
import java.security.cert.X509Certificate

/** How the connection to an Electrum server is secured. */
enum class ElectrumTransport { TCP, SSL }

/**
 * A SHA-256 pin of a server's leaf certificate. [Kind.SPKI_SHA256] pins the DER of the SubjectPublicKeyInfo (it
 * survives a renewal with the same key), [Kind.CERT_SHA256] pins the DER of the whole certificate. Only the
 * fingerprint is ever logged or shown, never a certificate.
 */
class CertificatePin private constructor(
    val kind: Kind,
    private val digest: ByteArray,
) {
    enum class Kind(
        val label: String,
    ) {
        SPKI_SHA256("spki-sha256"),
        CERT_SHA256("cert-sha256"),
    }

    /** Constant-time comparison; a fresh [MessageDigest] per call (they are not thread-safe). */
    fun matches(leaf: X509Certificate): Boolean {
        val der =
            when (kind) {
                Kind.SPKI_SHA256 -> leaf.publicKey.encoded
                Kind.CERT_SHA256 -> leaf.encoded
            }
        return MessageDigest.isEqual(MessageDigest.getInstance("SHA-256").digest(der), digest)
    }

    fun fingerprintHex(): String = digest.joinToString("") { "%02x".format(it) }

    override fun equals(other: Any?): Boolean =
        other is CertificatePin && kind == other.kind && MessageDigest.isEqual(digest, other.digest)

    override fun hashCode(): Int = kind.hashCode() * 31 + digest.contentHashCode()

    override fun toString(): String = "${kind.label}:${fingerprintHex()}"

    companion object {
        private const val DIGEST_HEX_LENGTH = 64

        /** `spki-sha256=<64 hex>` or `cert-sha256=<64 hex>`; the hex may be any case. Messages never contain [text]. */
        fun parse(text: String): CertificatePin {
            val eq = text.indexOf('=')
            require(eq > 0) { "malformed certificate pin" }
            val kind =
                Kind.entries.firstOrNull { it.label == text.substring(0, eq).lowercase() }
                    ?: throw IllegalArgumentException("unknown certificate pin type")
            val hex = text.substring(eq + 1).lowercase()
            require(hex.length == DIGEST_HEX_LENGTH && hex.all { it in '0'..'9' || it in 'a'..'f' }) {
                "a certificate pin is exactly $DIGEST_HEX_LENGTH hex characters"
            }
            return CertificatePin(
                kind,
                ByteArray(DIGEST_HEX_LENGTH / 2) { i ->
                    ((Character.digit(hex[2 * i], 16) shl 4) or Character.digit(hex[2 * i + 1], 16)).toByte()
                },
            )
        }
    }
}

/**
 * One Electrum server: `host`/`port`, plain TCP ([ElectrumTransport.TCP], the default) or TLS
 * ([ElectrumTransport.SSL], optionally pinned to the leaf certificate by [pin]). Either may go through a SOCKS
 * proxy, see [SocksProxyConfig]. Plain TCP is visible to the server and, without SOCKS, to any network observer;
 * through a Tor exit it can even be read or altered by the exit.
 */
data class ElectrumServerConfig(
    val host: String,
    val port: Int,
    val transport: ElectrumTransport = ElectrumTransport.TCP,
    val pin: CertificatePin? = null,
) {
    init {
        require(pin == null || transport == ElectrumTransport.SSL) { "a pin needs ssl://" }
    }

    val isOnion: Boolean get() = host.lowercase().trimEnd('.').endsWith(".onion")

    /** The quorum/duplicate key: the scheme and the pin are not part of it. */
    val identityKey: Pair<String, Int> get() = host.lowercase() to port

    companion object {
        /**
         * Strict parser shared by the browser configuration and the live fixtures: `host:port`, `[ipv6]:port`,
         * `tcp://...`, `ssl://...`, and `ssl://host:port/spki-sha256=<hex>` (or `cert-sha256=`).
         * @throws IllegalArgumentException on anything else; the message never contains the value.
         */
        fun parse(entry: String): ElectrumServerConfig {
            var rest = entry.trim()
            var transport = ElectrumTransport.TCP
            val schemeEnd = rest.indexOf("://")
            if (schemeEnd >= 0) {
                transport =
                    when (rest.substring(0, schemeEnd)) {
                        "tcp" -> ElectrumTransport.TCP
                        "ssl" -> ElectrumTransport.SSL
                        else -> throw IllegalArgumentException("unknown scheme (tcp:// or ssl://)")
                    }
                rest = rest.substring(schemeEnd + 3)
            }
            var pin: CertificatePin? = null
            val slash = rest.indexOf('/')
            if (slash >= 0) {
                pin = CertificatePin.parse(rest.substring(slash + 1))
                rest = rest.substring(0, slash)
            }
            val (host, port) = parseHostPort(rest)
            require(!host.lowercase().endsWith(".onion") || isV3Onion(host)) { "malformed .onion host" }
            return ElectrumServerConfig(host, port, transport, pin)
        }
    }
}

/** A SOCKS5 proxy (for example Tor on `127.0.0.1:9050`). The proxy resolves the server's host name. */
data class SocksProxyConfig(
    val host: String,
    val port: Int,
) {
    companion object {
        /** `host:port` or `socks5://host:port`; no path, no credentials. */
        fun parse(entry: String): SocksProxyConfig {
            var rest = entry.trim()
            if (rest.startsWith("socks5://")) rest = rest.removePrefix("socks5://")
            val (host, port) = parseHostPort(rest)
            return SocksProxyConfig(host, port)
        }
    }
}

private const val MAX_HOST_LENGTH = 253
private const val ONION_V3_LABEL_LENGTH = 56
private const val MAX_PORT = 65535
private const val MAX_PORT_DIGITS = 5

/** `host:port` or `[ipv6]:port` (brackets are removed, an explicit port is mandatory). */
private fun parseHostPort(entry: String): Pair<String, Int> {
    fun invalid(): Nothing = throw IllegalArgumentException("must be host:port or [ipv6]:port")
    val colon = entry.lastIndexOf(':')
    if (colon <= 0) invalid()
    var host = entry.substring(0, colon)
    val portText = entry.substring(colon + 1)
    if (host.startsWith('[')) {
        if (!host.endsWith(']')) invalid()
        host = host.substring(1, host.length - 1)
        if (':' !in host) invalid()
    } else if (':' in host) {
        invalid()
    }
    if (host.length !in 1..MAX_HOST_LENGTH) invalid()
    // a trailing dot would dodge the .onion checks and still resolve through the local DNS
    if (host.endsWith('.')) invalid()
    if (host.any { it.isWhitespace() || it.isISOControl() || it in "[]/@" }) invalid()
    if (portText.isEmpty() || portText.length > MAX_PORT_DIGITS || portText.any { it !in '0'..'9' }) invalid()
    val port = portText.toInt()
    if (port !in 1..MAX_PORT) invalid()
    return host to port
}

/** A v3 onion address: exactly one 56-character base32 label before `.onion`. */
private fun isV3Onion(host: String): Boolean {
    val label = host.lowercase().removeSuffix(".onion")
    return label.length == ONION_V3_LABEL_LENGTH && label.all { it in 'a'..'z' || it in '2'..'7' }
}

/**
 * The default server list is deliberately EMPTY: no unverified public server is shipped, and no default contact
 * reveals which views and payments a node is interested in. An operator has to configure servers.
 */
object ElectrumServers {
    val PLACEHOLDER: List<ElectrumServerConfig> = emptyList()
}
