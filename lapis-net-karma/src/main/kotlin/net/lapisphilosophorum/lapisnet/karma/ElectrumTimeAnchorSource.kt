package net.lapisphilosophorum.lapisnet.karma

import fr.acinq.bitcoin.Transaction
import io.github.oshai.kotlinlogging.KotlinLogging
import net.lapisphilosophorum.lapisnet.chain.BitcoinAddressDerivation
import net.lapisphilosophorum.lapisnet.chain.BoundedElectrumClient
import net.lapisphilosophorum.lapisnet.chain.ElectrumLimits
import net.lapisphilosophorum.lapisnet.chain.ElectrumRpc
import net.lapisphilosophorum.lapisnet.chain.ElectrumRpcException
import net.lapisphilosophorum.lapisnet.chain.ElectrumServerConfig
import net.lapisphilosophorum.lapisnet.chain.ElectrumServers
import net.lapisphilosophorum.lapisnet.chain.MIN_CONFIRMATIONS
import net.lapisphilosophorum.lapisnet.chain.SocksProxyConfig
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey

private val logger = KotlinLogging.logger {}

/** At most this many servers are asked for a candidate; more would only lengthen the wait. */
private const val MAX_SERVERS_ASKED = 8
private const val BLOCK_HEADER_BYTES = 80
private const val HEADER_TIME_OFFSET = 68

/** The time of the Bitcoin genesis block; no header can be older. */
private const val GENESIS_EPOCH_SECOND = 1_231_006_505L

/**
 * Finds the CANDIDATE anchor of this node's own identity: the first outgoing Bitcoin transaction and a tip height.
 * It is a source of candidates, NOT a verifier: nothing a server says here is trusted. Whatever this class returns
 * is checked afterwards by [KarmaAnchorVerifier] against block headers and a second server, exactly like the anchors
 * of everybody else's votes (see that class). A malicious server can therefore only make this node's own vote
 * ([AnchorVerificationState.REJECTED], [AnchorVerificationState.PENDING] or a missing anchor); it cannot make it
 * count for more.
 *
 * Every server of [rpcs] is asked (one [ElectrumRpc] per server; the first one that knows a transaction would be
 * enough for a candidate, but asking all costs little and lets the lowest honest answer win), and the lowest height
 * wins: disagreement is allowed here because the verifier decides.
 */
class ElectrumTimeAnchorSource(
    private val rpcs: List<ElectrumRpc>,
    /** Defense-in-depth cap on how many of a scripthash's history entries this class will fetch a
     * raw transaction for. A real address could in principle have an enormous transaction history;
     * without a cap, a single lookup could trigger unboundedly many `blockchain.transaction.get`
     * round-trips against a possibly-malicious or possibly-slow server. Only the EARLIEST (lowest
     * height) entries are ever needed for "first outgoing transaction", so entries are sorted
     * ascending by height before this cap is applied - the cap only bites for an address with an
     * implausibly long history, not for the common case. */
    private val maxHistoryEntriesScanned: Int = 2_000,
) : BitcoinTimeAnchorSource,
    AutoCloseable {
    /** One server. */
    constructor(rpc: ElectrumRpc, maxHistoryEntriesScanned: Int = 2_000) : this(listOf(rpc), maxHistoryEntriesScanned)

    /** Builds one [BoundedElectrumClient] per distinct server (direct TCP, or through [socks]). Does no network I/O. */
    constructor(
        servers: List<ElectrumServerConfig> = ElectrumServers.PLACEHOLDER,
        maxHistoryEntriesScanned: Int = 2_000,
        socks: SocksProxyConfig? = null,
    ) : this(
        buildClients(servers, socks, maxHistoryEntriesScanned),
        maxHistoryEntriesScanned,
    )

    init {
        require(rpcs.isNotEmpty()) { "at least one ElectrumRpc is needed" }
    }

    override fun close() {
        rpcs.forEach { runCatching { it.close() } }
    }

    /**
     * Asks every server (up to [MAX_SERVERS_ASKED]) for [pubkey]'s first confirmed transaction that spends a
     * P2WPKH output of that key, and returns the one with the lowest height ([TimeAnchorLookupResult.Found]);
     * [TimeAnchorLookupResult.NotFound] if at least one server answered and none found anything; and
     * [TimeAnchorLookupResult.LookupFailed] - never an uncaught exception - only if no server answered at all.
     * See [BitcoinAddressDerivation]'s class documentation for the recognized address type.
     */
    override fun findFirstOutgoingTransaction(pubkey: Secp256k1PublicKey): TimeAnchorLookupResult {
        var answered = false
        var best: TimeAnchorLookupResult.Found? = null
        for (rpc in rpcs.take(MAX_SERVERS_ASKED)) {
            try {
                val found = lookupOn(rpc, pubkey)
                answered = true
                if (found != null && (best == null || found.genesisBlockHeight < best.genesisBlockHeight)) best = found
            } catch (e: ElectrumRpcException) {
                // e.message is never shown to a caller (it could flow into an HTTP body); the detail stays in the log
                logger.warn(e) { "Electrum lookup failed on one server while resolving a Karma time anchor" }
            }
        }
        return when {
            best != null -> best
            answered -> TimeAnchorLookupResult.NotFound
            else -> TimeAnchorLookupResult.LookupFailed("Electrum lookup failed")
        }
    }

    /**
     * One server's answer: the lowest confirmed transaction of [pubkey]'s P2WPKH history that has an input with an
     * empty `scriptSig` and the witness `[signature, pubkey]`; `null` if there is none. A candidate that does not
     * parse is skipped, only an [ElectrumRpcException] aborts. The prevout is checked later by the verifier.
     */
    private fun lookupOn(
        rpc: ElectrumRpc,
        pubkey: Secp256k1PublicKey,
    ): TimeAnchorLookupResult.Found? {
        val scriptHash = BitcoinAddressDerivation.electrumScriptHash(pubkey)
        val confirmedAscending =
            rpc
                .scriptHashHistory(scriptHash)
                .filter { it.height > 0 }
                .sortedBy { it.height }
                .take(maxHistoryEntriesScanned)
        val targetPubkeyBytes = pubkey.bytes
        for (entry in confirmedAscending) {
            // rpc.rawTransaction() is deliberately OUTSIDE the try/catch below - a real ElectrumRpcException must
            // propagate (a failed server), never be conflated with unparseable bytes for a single candidate
            val rawBytes = rpc.rawTransaction(entry.txidInternal)
            val transaction =
                try {
                    Transaction.read(rawBytes)
                } catch (e: RuntimeException) {
                    logger.debug(e) { "skipping unparseable candidate transaction at height ${entry.height}" }
                    continue
                }
            val spendsFromTarget =
                transaction.txIn.any { txIn ->
                    val stack = txIn.witness.stack
                    txIn.signatureScript.size() == 0 &&
                        stack.size == 2 &&
                        stack[1].toByteArray().contentEquals(targetPubkeyBytes)
                }
            if (spendsFromTarget) {
                return TimeAnchorLookupResult.Found(entry.height, transaction.hash.value.toByteArray())
            }
        }
        return null
    }

    /**
     * The lowest tip any answering server reports (a server that is behind must not
     * make the vote claim a block it does not know).
     *
     * @throws ElectrumRpcException (fixed text, never server text) if no server answered
     */
    override fun currentChainTipHeight(): Int {
        var lowest: Int? = null
        for (rpc in rpcs.take(MAX_SERVERS_ASKED)) {
            try {
                val tip = rpc.tipHeight()
                lowest = if (lowest == null) tip else minOf(lowest, tip)
            } catch (e: ElectrumRpcException) {
                logger.warn(e) { "Electrum chain-tip lookup failed on one server while resolving a Karma time anchor" }
            }
        }
        return lowest ?: throw ElectrumRpcException("Electrum chain-tip lookup failed")
    }

    /**
     * The timestamp in the header at [currentChainTipHeight], from the first server that delivers a plausible one.
     *
     * @throws ElectrumRpcException (fixed text) if no server did
     */
    override fun currentChainTipEpochSecond(): Long {
        val tip = currentChainTipHeight()
        for (rpc in rpcs.take(MAX_SERVERS_ASKED)) {
            try {
                val header = rpc.blockHeaders(tip, 1).singleOrNull()
                if (header == null || header.size != BLOCK_HEADER_BYTES) continue
                var time = 0L
                // little-endian u32
                for (i in 3 downTo 0) time = (time shl 8) or (header[HEADER_TIME_OFFSET + i].toLong() and 0xFF)
                if (time >= GENESIS_EPOCH_SECOND) return time
            } catch (e: ElectrumRpcException) {
                logger.warn(e) { "Electrum header lookup failed on one server while reading the chain time" }
            }
        }
        throw ElectrumRpcException("Electrum chain time lookup failed")
    }

    /**
     * [currentChainTipHeight] minus `MIN_CONFIRMATIONS - 1` (never below [genesisHeight]): the block at that height
     * already has [MIN_CONFIRMATIONS] confirmations, so a verifier finds its six headers at once and the vote does not
     * have to wait about an hour as `pending`. This makes `t` smaller by five blocks, nothing more.
     */
    override fun anchorTipHeight(genesisHeight: Int): Int =
        maxOf(genesisHeight, currentChainTipHeight() - (MIN_CONFIRMATIONS - 1))

    private companion object {
        fun buildClients(
            servers: List<ElectrumServerConfig>,
            socks: SocksProxyConfig?,
            maxHistoryEntriesScanned: Int,
        ): List<ElectrumRpc> {
            val distinct = servers.distinctBy { it.identityKey }
            val limits = ElectrumLimits(maxHistoryEntries = maxHistoryEntriesScanned)
            if (distinct.isEmpty()) return listOf(BoundedElectrumClient(emptyList(), socks, limits = limits))
            return distinct.map { BoundedElectrumClient(listOf(it), socks, limits = limits) }
        }
    }
}
