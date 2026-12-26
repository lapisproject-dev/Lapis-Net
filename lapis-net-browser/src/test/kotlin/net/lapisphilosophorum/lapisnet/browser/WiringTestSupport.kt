package net.lapisphilosophorum.lapisnet.browser

import io.libp2p.core.multiformats.Multiaddr
import net.lapisphilosophorum.lapisnet.call.CallMediaEngine
import net.lapisphilosophorum.lapisnet.directory.DirectoryDhtLimits
import net.lapisphilosophorum.lapisnet.dm.MailboxRedeliveryScheduler
import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
import net.lapisphilosophorum.lapisnet.karma.BitcoinTimeAnchorSource
import net.lapisphilosophorum.lapisnet.karma.TimeAnchorLookupResult
import net.lapisphilosophorum.lapisnet.networking.relay.AutoRelayConfig
import net.lapisphilosophorum.lapisnet.policy.KarmaScoreLookup
import java.net.Socket
import java.nio.file.Files
import java.nio.file.Path
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

internal object WiringNoAnchor : BitcoinTimeAnchorSource {
    override fun findFirstOutgoingTransaction(pubkey: Secp256k1PublicKey): TimeAnchorLookupResult =
        TimeAnchorLookupResult.NotFound

    override fun currentChainTipHeight(): Int = 0
}

/** A fresh copy on every call - the browser zeroes what it is handed. */
internal fun testPassphrase(): CharArray = "wiring-test-passphrase".toCharArray()

/**
 * Starts a real [BrowserServer] on an OS-assigned loopback port with the V0.9.15 seams exposed. Background jobs default to
 * a very long first delay so that a test which does not care about them is not disturbed by them.
 */
internal fun startWiredTestServer(
    identity: DualKeyIdentity = DualKeyIdentity.generate(),
    config: BrowserConfig = BrowserConfig.DEFAULT,
    dataDirectory: Path = Files.createTempDirectory("wired-test"),
    callMediaEngineFactory: (() -> CallMediaEngine?)? = { FakeBrowserCallMediaEngine() },
    callRemoteOverride: CallRemote? = null,
    directoryDhtLimits: DirectoryDhtLimits = DirectoryDhtLimits(),
    dhtMaintenanceInterval: Duration = 60.seconds,
    dhtMaintenanceInitialDelay: Duration = 600.seconds,
    dhtMaintenanceHook: (() -> Unit)? = null,
    selfRecordCheckInterval: Duration = 600.seconds,
    mailboxRedeliverIntervalSeconds: Long = MailboxRedeliveryScheduler.DEFAULT_REDELIVER_INTERVAL_SECONDS,
    mailboxPollIntervalSeconds: Long = 60L,
    acceptanceRefreshInterval: Duration = 600.seconds,
    autoRelayConfig: AutoRelayConfig = AutoRelayConfig(),
    karmaLookupOverride: KarmaScoreLookup? = null,
    listenAddress: Multiaddr = Multiaddr("/ip4/127.0.0.1/tcp/0"),
    httpPort: Int = 0,
    anonymityLocator: ((net.lapisphilosophorum.lapisnet.directory.PeerDirectoryGossip) -> Any)? = null,
    postBodyProvideConfig: net.lapisphilosophorum.lapisnet.storage.BlockProvideConfig =
        net.lapisphilosophorum.lapisnet.storage
            .BlockProvideConfig(),
    persistMailFolders: Boolean = true,
    persistAcceptedContacts: Boolean = true,
    persistAddressBook: Boolean = true,
    persistBlockList: Boolean = true,
    dmHistoryWallClock: () -> Long = {
        java.time.Instant
            .now()
            .epochSecond
    },
): BrowserServer =
    registerForRawHttp(
        BrowserServer.start(
            identity = identity,
            httpPort = httpPort,
            listenAddress = listenAddress,
            dataDirectory = dataDirectory,
            karmaAnchorSource = WiringNoAnchor,
            dmKeystorePassphraseSource = ::testPassphrase,
            callMediaEngineFactory = callMediaEngineFactory,
            callRemoteOverride = callRemoteOverride,
            config = config,
            directoryDhtLimits = directoryDhtLimits,
            dhtMaintenanceInterval = dhtMaintenanceInterval,
            dhtMaintenanceInitialDelay = dhtMaintenanceInitialDelay,
            dhtMaintenanceHook = dhtMaintenanceHook,
            selfRecordCheckInterval = selfRecordCheckInterval,
            mailboxRedeliverIntervalSeconds = mailboxRedeliverIntervalSeconds,
            mailboxPollIntervalSeconds = mailboxPollIntervalSeconds,
            acceptanceRefreshInterval = acceptanceRefreshInterval,
            autoRelayConfig = autoRelayConfig,
            karmaLookupOverride = karmaLookupOverride,
            dmHistoryWallClock = dmHistoryWallClock,
            anonymityLocator = anonymityLocator,
            postBodyProvideConfig = postBodyProvideConfig,
            persistMailFolders = persistMailFolders,
            persistAcceptedContacts = persistAcceptedContacts,
            persistAddressBook = persistAddressBook,
            persistBlockList = persistBlockList,
        ),
    )

private val rawHttpTokens = java.util.concurrent.ConcurrentHashMap<Int, String>()

/** Makes [rawHttp] send the API token of [server] to its port by default (an existing route test is not about the token). */
internal fun registerForRawHttp(server: BrowserServer): BrowserServer {
    rawHttpTokens[server.boundPort] = server.apiTokenForTesting.hex
    return server
}

/** A raw response: status, header values by lower-case name, body text. */
internal class RawResponse(
    val status: Int,
    val headers: Map<String, List<String>>,
    val body: String,
) {
    fun header(name: String): String? = headers[name.lowercase()]?.firstOrNull()

    fun headerValues(name: String): List<String> = headers[name.lowercase()].orEmpty()
}

/** The API token of the wired test server on [port], if one is registered. */
internal fun tokenForPort(port: Int): String? = rawHttpTokens[port]

/**
 * A raw HTTP/1.1 exchange, because the JDK client forbids setting `Host`. Returns `(status, body)`. With
 * [authenticate] (the default) the `X-Lapis-Token` of the server registered for [port] is added; the denial tests of the
 * access guard pass `false`.
 */
internal fun rawHttp(
    port: Int,
    method: String,
    path: String,
    headers: Map<String, String> = emptyMap(),
    body: String? = null,
    authenticate: Boolean = true,
): Pair<Int, String> {
    val response = rawHttpResponse(port, method, path, headers, body, authenticate)
    return response.status to response.body
}

/** Like [rawHttp] but with the response headers. */
internal fun rawHttpResponse(
    port: Int,
    method: String,
    path: String,
    headers: Map<String, String> = emptyMap(),
    body: String? = null,
    authenticate: Boolean = true,
): RawResponse {
    val token = if (authenticate) rawHttpTokens[port] else null
    val sentHeaders =
        if (token != null && !headers.keys.any { it.equals(API_TOKEN_HEADER, true) }) {
            headers + (API_TOKEN_HEADER to token)
        } else {
            headers
        }
    Socket("127.0.0.1", port).use { socket ->
        socket.soTimeout = 15_000
        val bytes = body?.toByteArray(Charsets.UTF_8)
        val request =
            buildString {
                append("$method $path HTTP/1.1\r\n")
                sentHeaders.forEach { (k, v) -> append("$k: $v\r\n") }
                if (bytes != null) append("Content-Length: ${bytes.size}\r\n")
                append("Connection: close\r\n\r\n")
            }
        socket.getOutputStream().write(request.toByteArray(Charsets.UTF_8))
        if (bytes != null) socket.getOutputStream().write(bytes)
        socket.getOutputStream().flush()
        val response = socket.getInputStream().readBytes().toString(Charsets.UTF_8)
        val head = response.substringBefore("\r\n\r\n")
        val lines = head.split("\r\n")
        val status = lines.first().split(' ')[1].toInt()
        val parsed = linkedMapOf<String, MutableList<String>>()
        for (line in lines.drop(1)) {
            val idx = line.indexOf(':')
            if (idx <= 0) continue
            parsed
                .getOrPut(
                    line.substring(0, idx).trim().lowercase(),
                ) { mutableListOf() }
                .add(line.substring(idx + 1).trim())
        }
        return RawResponse(status, parsed, response.substringAfter("\r\n\r\n", ""))
    }
}

internal fun hexOfKey(key: Secp256k1PublicKey): String = key.bytes.joinToString("") { "%02x".format(it) }

internal fun awaitCondition(
    timeoutSeconds: Long,
    message: String,
    condition: () -> Boolean,
) {
    val deadline = System.nanoTime() + timeoutSeconds * 1_000_000_000L
    while (System.nanoTime() < deadline) {
        if (condition()) return
        Thread.sleep(100)
    }
    check(condition()) { message }
}
