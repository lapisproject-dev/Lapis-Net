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
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey

private val logger = KotlinLogging.logger {}

/**
 * The real, client-side-only [BitcoinTimeAnchorSource] implementation - a "trusting light client",
 * NOT a trustless SPV client. No genuine SPV client library exists on Maven Central for Kotlin/JVM
 * (confirmed during this wave's planning); building real header-chain-verified SPV from scratch is
 * out of scope for this wave. Every response from [rpc] - history entries, raw transaction bytes,
 * chain tip height - is trusted at face value, with NO merkle-proof verification against a block
 * header chain and NO independent cross-check against a second server. A malicious or compromised
 * Electrum server can lie to this class about ANY of those facts, and this class has no way to
 * detect it. This is an accepted, explicitly-named scope limitation for this wave, exactly mirroring
 * [net.lapisphilosophorum.lapisnet.virtus.OnChainProof]'s own "structural/trusting, not verified"
 * precedent - and it only matters for THIS node's own outgoing vote (see [KarmaAnchorCache]), since
 * [KarmaGossip] never calls this class at all (see that class's doc comment on why chain
 * verification never happens in the gossip path).
 */
class ElectrumTimeAnchorSource(
    private val rpc: ElectrumRpc,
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
    /** Builds a [BoundedElectrumClient] over [servers] (direct TCP). Constructing does no network I/O. */
    constructor(
        servers: List<ElectrumServerConfig> = ElectrumServers.PLACEHOLDER,
        maxHistoryEntriesScanned: Int = 2_000,
    ) : this(
        BoundedElectrumClient(servers, null, limits = ElectrumLimits(maxHistoryEntries = maxHistoryEntriesScanned)),
        maxHistoryEntriesScanned,
    )

    override fun close() = rpc.close()

    /**
     * Fetches [pubkey]'s P2WPKH scripthash history (capped at [maxHistoryEntriesScanned], earliest
     * height first), and for each CONFIRMED candidate (Electrum protocol convention: `height > 0` -
     * `0` or negative means unconfirmed/mempool, never a real "genesis" height a [ChainAnchorClaim]
     * should anchor to) fetches its raw transaction bytes and parses them with `bitcoin-kmp`'s real
     * `Transaction.read`, scanning every input's witness stack for a second item equal to [pubkey]'s
     * compressed bytes - see [BitcoinAddressDerivation]'s class doc comment for why that alone
     * proves "this identity's key authorized a spend" for a P2WPKH input. Returns
     * [TimeAnchorLookupResult.Found] for the first (lowest-height) match, [TimeAnchorLookupResult.NotFound]
     * if none of the scanned candidates match, and [TimeAnchorLookupResult.LookupFailed] - never an
     * uncaught exception - for any RPC failure.
     *
     * An individual candidate transaction that fails to parse (corrupt bytes, a server returning
     * something unexpected for that one entry) is skipped and logged, not treated as a fatal
     * failure of the whole lookup - only an [ElectrumRpcException] (a real RPC/connection failure)
     * aborts the whole call as [TimeAnchorLookupResult.LookupFailed].
     */
    override fun findFirstOutgoingTransaction(pubkey: Secp256k1PublicKey): TimeAnchorLookupResult =
        try {
            val scriptHash = BitcoinAddressDerivation.electrumScriptHash(pubkey)
            val confirmedAscending =
                rpc
                    .scriptHashHistory(scriptHash)
                    .filter { it.height > 0 }
                    .sortedBy { it.height }
                    .take(maxHistoryEntriesScanned)

            val targetPubkeyBytes = pubkey.bytes
            var found: TimeAnchorLookupResult.Found? = null
            for (entry in confirmedAscending) {
                // rpc.rawTransaction() is deliberately OUTSIDE the inner try/catch below - a real
                // ElectrumRpcException from the RPC layer itself must propagate to the outer catch
                // (a whole-lookup LookupFailed), never be conflated with Transaction.read()'s own
                // RuntimeExceptions on merely-unparseable bytes for a single candidate (which alone
                // should be skipped, not treated as a fatal RPC failure).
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
                        stack.size >= 2 && stack[1].toByteArray().contentEquals(targetPubkeyBytes)
                    }
                if (spendsFromTarget) {
                    found = TimeAnchorLookupResult.Found(entry.height, transaction.hash.value.toByteArray())
                    break
                }
            }
            found ?: TimeAnchorLookupResult.NotFound
        } catch (e: ElectrumRpcException) {
            // e.message of an arbitrary ElectrumRpc implementation must never reach a caller, let alone flow all the way out to an
            // HTTP response body (KarmaAnchorCache.currentClaimFor wraps LookupFailed.reason
            // directly into KarmaAnchorResolutionException.message, which BrowserApi's
            // POST /api/karma handler echoes into its 502 body). The full detail is still logged
            // server-side here, at the one place that actually has it; only a generic, fixed
            // reason crosses this trust boundary.
            logger.warn(e) { "Electrum lookup failed while resolving a Karma time anchor" }
            TimeAnchorLookupResult.LookupFailed("Electrum lookup failed")
        }

    /** @throws ElectrumRpcException on any RPC/connection failure - there is no safe non-throwing
     * value for a chain tip query, see [BitcoinTimeAnchorSource.currentChainTipHeight]'s doc
     * comment. The thrown exception's message is always the fixed, generic string below, never
     * [rpc]'s own - mirrors [findFirstOutgoingTransaction]'s identical sanitization: a raw
     * [ElectrumRpcException] from an [ElectrumRpc] implementation is not trusted to be free of server
     * text, which must never cross out to a caller - let alone all the way
     * out to an HTTP response body ([KarmaAnchorCache.currentClaimFor] wraps this exception's
     * message directly into [KarmaAnchorResolutionException], which `BrowserApi`'s
     * `POST /api/karma` handler echoes into its 502 body). Full detail is still logged server-side
     * here, at the one place that actually has it. */
    override fun currentChainTipHeight(): Int =
        try {
            rpc.tipHeight()
        } catch (e: ElectrumRpcException) {
            logger.warn(e) { "Electrum chain-tip lookup failed while resolving a Karma time anchor" }
            throw ElectrumRpcException("Electrum chain-tip lookup failed", e)
        }
}
