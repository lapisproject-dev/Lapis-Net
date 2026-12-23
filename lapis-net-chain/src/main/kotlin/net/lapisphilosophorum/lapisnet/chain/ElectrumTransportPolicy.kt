package net.lapisphilosophorum.lapisnet.chain

/** How this node may reach its Electrum servers. */
enum class ElectrumMode { NONE, CLEARNET, SOCKS, BLOCKED_BY_ANONYMITY }

object ElectrumTransportPolicy {
    /** A SOCKS proxy is always allowed; a direct connection in anonymity mode needs the explicit opt-in. */
    fun resolveMode(
        servers: List<ElectrumServerConfig>,
        socks: SocksProxyConfig?,
        anonymityActive: Boolean,
        allowClearnetInAnonymity: Boolean,
    ): ElectrumMode =
        when {
            servers.isEmpty() -> ElectrumMode.NONE
            socks != null -> ElectrumMode.SOCKS
            anonymityActive && !allowClearnetInAnonymity -> ElectrumMode.BLOCKED_BY_ANONYMITY
            else -> ElectrumMode.CLEARNET
        }

    /** `.onion` is reachable only through SOCKS; resolving it locally would leak it to the DNS resolver. */
    fun requireNoOnionWithoutSocks(
        servers: List<ElectrumServerConfig>,
        socks: SocksProxyConfig?,
    ) {
        require(socks != null || servers.none { it.isOnion }) {
            ".onion Electrum servers need a SOCKS proxy; resolving them locally would leak the name to DNS"
        }
    }
}
