package net.lapisphilosophorum.lapisnet.chain

/**
 * `host`/`port` of one Electrum server. **Plaintext TCP only** (optionally through a SOCKS proxy, see
 * [SocksProxyConfig]): [BoundedElectrumClient] has no TLS, so [port] must be a plaintext Electrum port
 * (conventionally `50001`). Queries are visible to the server and, without SOCKS, to any network observer.
 */
data class ElectrumServerConfig(
    val host: String,
    val port: Int,
)

/** A SOCKS proxy (for example Tor on `127.0.0.1:9050`). The proxy resolves the server's host name. */
data class SocksProxyConfig(
    val host: String,
    val port: Int,
)

/**
 * The default server list is deliberately EMPTY: no unverified public server is shipped, and no default contact
 * reveals which views and payments a node is interested in. An operator has to configure servers.
 */
object ElectrumServers {
    val PLACEHOLDER: List<ElectrumServerConfig> = emptyList()
}
