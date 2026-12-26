package net.lapisphilosophorum.lapisnet.browser

import net.lapisphilosophorum.lapisnet.chain.ElectrumServerConfig
import net.lapisphilosophorum.lapisnet.chain.ElectrumTransportPolicy
import net.lapisphilosophorum.lapisnet.chain.SocksProxyConfig
import net.lapisphilosophorum.lapisnet.dm.DmAcceptancePolicy
import net.lapisphilosophorum.lapisnet.dm.DmHistoryRetention
import net.lapisphilosophorum.lapisnet.mail.MailAcceptanceGate
import net.lapisphilosophorum.lapisnet.mail.MailAcceptancePolicy
import net.lapisphilosophorum.lapisnet.networking.config.InvalidWiringOptionException
import net.lapisphilosophorum.lapisnet.networking.config.NodeWiringOptions
import net.lapisphilosophorum.lapisnet.policy.AcceptanceGate
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.util.Properties

/**
 * Which DM/call acceptance gates the operator switched on (V0.9.15). **All off by default** (accept-all): with the
 * gates on by default an empty trust graph would silently block every stranger, including a legitimate first
 * contact. [AcceptanceGate]s combine with OR semantics (a sender passing any one is accepted), see
 * [net.lapisphilosophorum.lapisnet.policy.AcceptanceGateEvaluator].
 */
data class DmAcceptanceSettings(
    val veritasGate: Boolean = false,
    /** `null` = no Karma gate. Validated: finite and `>= 0`. */
    val karmaMinScore: Double? = null,
    /** Validated `>= 1`. The Lightning-deposit bypass floor of the policy. */
    val minDepositMsat: Long = DmAcceptancePolicy.DM_DEFAULT_MIN_DEPOSIT_MSAT,
) {
    init {
        require(karmaMinScore == null || (karmaMinScore.isFinite() && karmaMinScore >= 0.0)) {
            "karmaMinScore must be finite and >= 0"
        }
        require(minDepositMsat >= 1) { "minDepositMsat must be >= 1" }
    }

    fun gates(): List<AcceptanceGate> =
        buildList {
            if (veritasGate) add(AcceptanceGate.VeritasPath)
            karmaMinScore?.let { add(AcceptanceGate.KarmaThreshold(it)) }
        }

    val enabled: Boolean get() = gates().isNotEmpty()
}

/**
 * Which mail acceptance gates the operator switched on (V0.9.17). Same semantics as [DmAcceptanceSettings]: **all off
 * by default**, OR across gates. With a gate on, mail from a sender who passes none of them (and is not an accepted
 * contact) is discarded without a reply. [minDepositMsat] has no effect until a deposit transport exists.
 */
data class MailAcceptanceSettings(
    val veritasGate: Boolean = false,
    /** `null` = no Karma gate. Validated: finite and `>= 0`. */
    val karmaMinScore: Double? = null,
    /** Validated `>= 1`. */
    val minDepositMsat: Long = MailAcceptancePolicy.DEFAULT_MIN_DEPOSIT_MSAT,
) {
    init {
        require(karmaMinScore == null || (karmaMinScore.isFinite() && karmaMinScore >= 0.0)) {
            "karmaMinScore must be finite and >= 0"
        }
        require(minDepositMsat >= 1) { "minDepositMsat must be >= 1" }
    }

    fun gates(): List<MailAcceptanceGate> =
        buildList {
            if (veritasGate) add(MailAcceptanceGate.VeritasPath)
            karmaMinScore?.let { add(MailAcceptanceGate.KarmaThreshold(it)) }
        }

    val enabled: Boolean get() = gates().isNotEmpty()
}

/**
 * Electrum access for the on-chain proof check and the Karma time anchor. **No server by default.** Server
 * addresses come only from the operator, so private and loopback addresses (a local electrs) are deliberately
 * allowed. Plain TCP or TLS (`ssl://`, optionally pinned), directly or through a SOCKS5 proxy.
 */
data class ElectrumSettings(
    val servers: List<ElectrumServerConfig> = emptyList(),
    val socksProxy: SocksProxyConfig? = null,
    /** In anonymity mode there is no direct Electrum connection unless this is set. */
    val allowClearnetInAnonymity: Boolean = false,
)

/** How long the direct message history is kept; 90 days by default. */
data class DmHistorySettings(
    val retention: DmHistoryRetention = DmHistoryRetention.DEFAULT,
)

/** The complete operator configuration of one browser process: shared wiring options plus acceptance gates. */
data class BrowserConfig(
    val wiring: NodeWiringOptions = NodeWiringOptions(),
    val acceptance: DmAcceptanceSettings = DmAcceptanceSettings(),
    val mailAcceptance: MailAcceptanceSettings = MailAcceptanceSettings(),
    val electrum: ElectrumSettings = ElectrumSettings(),
    val dmHistory: DmHistorySettings = DmHistorySettings(),
) {
    companion object {
        val DEFAULT = BrowserConfig()

        /** Name of the optional properties file inside `LAPISNET_HOME`. */
        const val FILE_NAME = "browser.properties"

        /** Hard cap on the file size: the file is operator-written and tiny. */
        const val MAX_FILE_BYTES = 64 * 1024L

        private const val KEY_VERITAS_GATE = "dm-veritas-gate"
        private const val KEY_KARMA_MIN = "dm-karma-min-score"
        private const val KEY_MIN_DEPOSIT = "dm-min-deposit-msat"
        private const val KEY_MAIL_VERITAS_GATE = "mail-veritas-gate"
        private const val KEY_MAIL_KARMA_MIN = "mail-karma-min-score"
        private const val KEY_MAIL_MIN_DEPOSIT = "mail-min-deposit-msat"
        private const val KEY_ELECTRUM_SERVERS = "electrum-servers"
        private const val KEY_ELECTRUM_SOCKS = "electrum-socks-proxy"
        private const val KEY_ELECTRUM_CLEARNET = "electrum-allow-clearnet-in-anonymity"
        private val ELECTRUM_KEYS = setOf(KEY_ELECTRUM_SERVERS, KEY_ELECTRUM_SOCKS, KEY_ELECTRUM_CLEARNET)
        private const val MAX_ELECTRUM_SERVERS = 8
        private const val KEY_DM_HISTORY_RETENTION = "dm-history-retention-days"
        private val HISTORY_KEYS = setOf(KEY_DM_HISTORY_RETENTION)

        private val ACCEPTANCE_KEYS =
            setOf(
                KEY_VERITAS_GATE,
                KEY_KARMA_MIN,
                KEY_MIN_DEPOSIT,
                KEY_MAIL_VERITAS_GATE,
                KEY_MAIL_KARMA_MIN,
                KEY_MAIL_MIN_DEPOSIT,
            )

        /** File key (camelCase) to canonical key. */
        private val FILE_KEYS =
            mapOf(
                "reachability" to NodeWiringOptions.KEY_REACHABILITY,
                "autoRelay" to NodeWiringOptions.KEY_AUTO_RELAY,
                "dhtFallback" to NodeWiringOptions.KEY_DHT_FALLBACK,
                "publishRelayReliability" to NodeWiringOptions.KEY_PUBLISH_RELAY_RELIABILITY,
                "holePunching" to NodeWiringOptions.KEY_HOLE_PUNCHING,
                "anonymity" to NodeWiringOptions.KEY_ANONYMITY,
                "anonymityAllowCallMedia" to NodeWiringOptions.KEY_ANONYMITY_ALLOW_CALL_MEDIA,
                "anonymityPadding" to NodeWiringOptions.KEY_ANONYMITY_PADDING,
                "providePostBodies" to NodeWiringOptions.KEY_PROVIDE_POST_BODIES,
                "dmAcceptance.veritasGate" to KEY_VERITAS_GATE,
                "dmAcceptance.karmaMinScore" to KEY_KARMA_MIN,
                "dmAcceptance.minDepositMsat" to KEY_MIN_DEPOSIT,
                "mailAcceptance.veritasGate" to KEY_MAIL_VERITAS_GATE,
                "mailAcceptance.karmaMinScore" to KEY_MAIL_KARMA_MIN,
                "mailAcceptance.minDepositMsat" to KEY_MAIL_MIN_DEPOSIT,
                "electrumServers" to KEY_ELECTRUM_SERVERS,
                "electrumSocksProxy" to KEY_ELECTRUM_SOCKS,
                "electrumAllowClearnetInAnonymity" to KEY_ELECTRUM_CLEARNET,
                "dmHistory.retentionDays" to KEY_DM_HISTORY_RETENTION,
            )

        /** The Lapis Net home directory: `$LAPISNET_HOME`, else `~/.lapisnet`. */
        fun defaultHome(env: Map<String, String> = System.getenv()): Path =
            Path.of(env["LAPISNET_HOME"] ?: (System.getProperty("user.home") + "/.lapisnet"))

        /**
         * Precedence: command-line arguments, then `LAPISNET_*` environment variables, then
         * `$home/browser.properties`, then the defaults. **An invalid value in ANY source aborts**, even where a
         * higher-priority source would have overridden it.
         *
         * @throws InvalidWiringOptionException on any invalid, unknown or inconsistent setting, or an unreadable file
         */
        fun load(
            args: List<String>,
            env: Map<String, String> = System.getenv(),
            home: Path = defaultHome(env),
        ): BrowserConfig {
            val fromFile = readFile(home.resolve(FILE_NAME))
            val fromEnv = readEnv(env)
            val fromArgs = NodeWiringOptions.parseCliArgs(args)
            val merged = LinkedHashMap<String, String>()
            for (layer in listOf(fromFile, fromEnv, fromArgs)) {
                validateLayer(layer)
                merged.putAll(layer)
            }
            val wiring = NodeWiringOptions.resolve(merged.filterKeys { it in NodeWiringOptions.KNOWN_KEYS })
            return BrowserConfig(
                wiring,
                resolveDmAcceptance(merged),
                resolveMailAcceptance(merged),
                resolveElectrum(merged),
                resolveDmHistory(merged),
            )
        }

        private fun validateLayer(layer: Map<String, String>) {
            NodeWiringOptions.validateValues(layer.filterKeys { it in NodeWiringOptions.KNOWN_KEYS })
            for (key in layer.keys) {
                if (key !in NodeWiringOptions.KNOWN_KEYS &&
                    key !in ACCEPTANCE_KEYS &&
                    key !in ELECTRUM_KEYS &&
                    key !in HISTORY_KEYS
                ) {
                    throw InvalidWiringOptionException("unknown option --$key")
                }
            }
            resolveDmAcceptance(layer)
            resolveMailAcceptance(layer)
            resolveElectrum(layer)
            resolveDmHistory(layer)
        }

        private fun resolveDmHistory(raw: Map<String, String>): DmHistorySettings {
            val value = raw[KEY_DM_HISTORY_RETENTION] ?: return DmHistorySettings()
            val retention =
                DmHistoryRetention.parse(value)
                    ?: throw InvalidWiringOptionException("--$KEY_DM_HISTORY_RETENTION must be 30..3650 or never")
            return DmHistorySettings(retention)
        }

        private fun resolveElectrum(raw: Map<String, String>): ElectrumSettings {
            val servers = raw[KEY_ELECTRUM_SERVERS]?.let { parseServers(it) } ?: emptyList()
            val socks =
                raw[KEY_ELECTRUM_SOCKS]?.let {
                    try {
                        SocksProxyConfig.parse(it)
                    } catch (e: IllegalArgumentException) {
                        throw InvalidWiringOptionException(
                            "--$KEY_ELECTRUM_SOCKS must be host:port or socks5://host:port",
                        )
                    }
                }
            val clearnet = raw[KEY_ELECTRUM_CLEARNET]?.let { parseBoolean(KEY_ELECTRUM_CLEARNET, it) } ?: false
            try {
                ElectrumTransportPolicy.requireNoOnionWithoutSocks(servers, socks)
            } catch (e: IllegalArgumentException) {
                throw InvalidWiringOptionException(
                    "--$KEY_ELECTRUM_SERVERS has a .onion server but --$KEY_ELECTRUM_SOCKS is not set",
                )
            }
            return ElectrumSettings(servers, socks, clearnet)
        }

        private fun parseServers(raw: String): List<ElectrumServerConfig> {
            val value = raw.trim()
            if (value.isEmpty()) return emptyList()
            val entries = value.split(',')
            if (entries.size > MAX_ELECTRUM_SERVERS) {
                throw InvalidWiringOptionException(
                    "--$KEY_ELECTRUM_SERVERS takes at most $MAX_ELECTRUM_SERVERS entries",
                )
            }
            val servers =
                entries.map {
                    try {
                        ElectrumServerConfig.parse(it)
                    } catch (e: IllegalArgumentException) {
                        throw InvalidWiringOptionException(
                            "--$KEY_ELECTRUM_SERVERS must be [tcp://|ssl://]host:port[/spki-sha256=<hex>]",
                        )
                    }
                }
            if (servers.map { it.identityKey }.toSet().size != servers.size) {
                throw InvalidWiringOptionException("--$KEY_ELECTRUM_SERVERS has a duplicate entry")
            }
            return servers
        }

        private fun resolveDmAcceptance(raw: Map<String, String>): DmAcceptanceSettings {
            val veritas = raw[KEY_VERITAS_GATE]?.let { parseBoolean(KEY_VERITAS_GATE, it) } ?: false
            val karma = raw[KEY_KARMA_MIN]?.let { parseKarma(KEY_KARMA_MIN, it) }
            val deposit =
                raw[KEY_MIN_DEPOSIT]?.let { parseDeposit(KEY_MIN_DEPOSIT, it) }
                    ?: DmAcceptancePolicy.DM_DEFAULT_MIN_DEPOSIT_MSAT
            return DmAcceptanceSettings(veritas, karma, deposit)
        }

        private fun resolveMailAcceptance(raw: Map<String, String>): MailAcceptanceSettings {
            val veritas = raw[KEY_MAIL_VERITAS_GATE]?.let { parseBoolean(KEY_MAIL_VERITAS_GATE, it) } ?: false
            val karma = raw[KEY_MAIL_KARMA_MIN]?.let { parseKarma(KEY_MAIL_KARMA_MIN, it) }
            val deposit =
                raw[KEY_MAIL_MIN_DEPOSIT]?.let { parseDeposit(KEY_MAIL_MIN_DEPOSIT, it) }
                    ?: MailAcceptancePolicy.DEFAULT_MIN_DEPOSIT_MSAT
            return MailAcceptanceSettings(veritas, karma, deposit)
        }

        private fun parseBoolean(
            key: String,
            raw: String,
        ): Boolean =
            when (raw.trim().lowercase()) {
                "true" -> true
                "false" -> false
                else -> throw InvalidWiringOptionException("--$key must be true|false")
            }

        private fun parseKarma(
            key: String,
            raw: String,
        ): Double {
            val value =
                raw.trim().toDoubleOrNull()
                    ?: throw InvalidWiringOptionException("--$key must be a number")
            if (!value.isFinite() || value < 0.0) {
                throw InvalidWiringOptionException("--$key must be finite and >= 0")
            }
            return value
        }

        private fun parseDeposit(
            key: String,
            raw: String,
        ): Long {
            val value =
                raw.trim().toLongOrNull()
                    ?: throw InvalidWiringOptionException("--$key must be an integer")
            if (value < 1) throw InvalidWiringOptionException("--$key must be >= 1")
            return value
        }

        private fun readEnv(env: Map<String, String>): Map<String, String> {
            val result = LinkedHashMap(NodeWiringOptions.fromEnvironment(env))
            for (key in ACCEPTANCE_KEYS + ELECTRUM_KEYS + HISTORY_KEYS) {
                env[NodeWiringOptions.envNameOf(key)]?.let { result[key] = it }
            }
            return result
        }

        private fun readFile(path: Path): Map<String, String> {
            if (!Files.exists(path)) return emptyMap()
            val properties = Properties()
            val size =
                try {
                    Files.size(path)
                } catch (e: IOException) {
                    throw InvalidWiringOptionException("$FILE_NAME is not readable")
                }
            if (size > MAX_FILE_BYTES) {
                throw InvalidWiringOptionException("$FILE_NAME is larger than $MAX_FILE_BYTES bytes")
            }
            try {
                Files.newInputStream(path).use { properties.load(it) }
            } catch (e: IOException) {
                throw InvalidWiringOptionException("$FILE_NAME is not readable")
            } catch (e: IllegalArgumentException) {
                throw InvalidWiringOptionException("$FILE_NAME is malformed")
            }
            val result = LinkedHashMap<String, String>()
            for (name in properties.stringPropertyNames()) {
                val canonical =
                    FILE_KEYS[name] ?: throw InvalidWiringOptionException("unknown key '$name' in $FILE_NAME")
                result[canonical] = properties.getProperty(name)
            }
            return result
        }

        /** Help text for the browser-specific settings. */
        val HELP_TEXT: String =
            """
            |Browser settings (same keys as command-line options, environment variables and $FILE_NAME):
            |  --dm-veritas-gate=true|false      [false]   file key dmAcceptance.veritasGate
            |  --dm-karma-min-score=<number>     [off]     file key dmAcceptance.karmaMinScore (finite, >= 0)
            |  --dm-min-deposit-msat=<integer>   [1000000] file key dmAcceptance.minDepositMsat (>= 1)
            |  --dm-history-retention-days=<30..3650|never> [90] file key dmHistory.retentionDays
            |  --mail-veritas-gate=true|false    [false]   file key mailAcceptance.veritasGate
            |  --mail-karma-min-score=<number>   [off]     file key mailAcceptance.karmaMinScore (finite, >= 0)
            |  --mail-min-deposit-msat=<integer> [1000000] file key mailAcceptance.minDepositMsat (>= 1; no effect yet)
            |  --electrum-servers=<list>         [none]    file key electrumServers (max 8; see below)
            |  --electrum-socks-proxy=<host:port> [off]    file key electrumSocksProxy (SOCKS5)
            |  --electrum-allow-clearnet-in-anonymity=true|false [false] file key electrumAllowClearnetInAnonymity
            |Electrum servers verify on-chain LTR boosts and serve the Karma time anchor. Entry syntax:
            |host:port or tcp://host:port (plain TCP), ssl://host:port (TLS, JDK trust store and host name check),
            |ssl://host:port/spki-sha256=<64 hex> or /cert-sha256=<64 hex> (TLS pinned to the leaf, for self-signed
            |servers; the pin alone decides). A .onion server needs --electrum-socks-proxy.
            |Without a server, on-chain boosts do not count. Examples: a local electrs
            |--electrum-servers=127.0.0.1:50001, or through Tor --electrum-socks-proxy=127.0.0.1:9050.
            |With a mail gate on, mail from a sender who passes none of them is discarded; the sender is not told.
            |Acceptance gates are off by default (everybody is accepted). With a gate on, a sender who passes
            |none of them is quarantined (DM) or silently blocked (call). Priority: arguments, environment
            |(LAPISNET_*), ${'$'}LAPISNET_HOME/$FILE_NAME, defaults. An invalid value aborts the start.
            """.trimMargin()
    }
}
