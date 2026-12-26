package net.lapisphilosophorum.lapisnet.karma

import fr.acinq.bitcoin.ByteVector
import fr.acinq.bitcoin.OutPoint
import fr.acinq.bitcoin.Satoshi
import fr.acinq.bitcoin.ScriptWitness
import fr.acinq.bitcoin.Transaction
import fr.acinq.bitcoin.TxId
import fr.acinq.bitcoin.TxIn
import fr.acinq.bitcoin.TxOut
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldNotContain
import io.kotest.matchers.types.shouldBeInstanceOf
import net.lapisphilosophorum.lapisnet.chain.BitcoinAddressDerivation
import net.lapisphilosophorum.lapisnet.chain.BoundedElectrumClient
import net.lapisphilosophorum.lapisnet.chain.CoinbaseProof
import net.lapisphilosophorum.lapisnet.chain.ElectrumRpc
import net.lapisphilosophorum.lapisnet.chain.ElectrumRpcException
import net.lapisphilosophorum.lapisnet.chain.ElectrumServers
import net.lapisphilosophorum.lapisnet.chain.HistoryEntry
import net.lapisphilosophorum.lapisnet.chain.MerkleProof
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey

private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

/** No real network I/O - canned responses only, mirroring the plan's "test-only, no real network"
 * seam for [ElectrumRpc]. */
private class FakeElectrumRpc(
    private val historyByScriptHash: Map<String, List<HistoryEntry>> = emptyMap(),
    private val rawTxByHash: Map<String, ByteArray> = emptyMap(),
    private val tip: Int = 1_000_000,
    private val failHistory: Boolean = false,
    private val failRawTx: Boolean = false,
) : ElectrumRpc {
    override fun scriptHashHistory(scriptHash: ByteArray): List<HistoryEntry> {
        if (failHistory) throw ElectrumRpcException("simulated scripthash history failure")
        return historyByScriptHash[scriptHash.toHex()] ?: emptyList()
    }

    override fun rawTransaction(txidInternal: ByteArray): ByteArray {
        if (failRawTx) throw ElectrumRpcException("simulated raw transaction failure")
        return rawTxByHash[txidInternal.toHex()]
            ?: throw ElectrumRpcException("no such transaction in fake: ${txidInternal.toHex()}")
    }

    override fun tipHeight(): Int = tip

    override fun transactionMerkle(
        txidInternal: ByteArray,
        height: Int,
    ): MerkleProof = error("not used by karma")

    override fun coinbaseProof(height: Int): CoinbaseProof = error("not used by karma")

    override fun blockHeaders(
        startHeight: Int,
        count: Int,
    ): List<ByteArray> = error("not used by karma")
}

private abstract class FailingTipRpc : ElectrumRpc {
    override fun scriptHashHistory(scriptHash: ByteArray) = emptyList<HistoryEntry>()

    override fun rawTransaction(txidInternal: ByteArray) = ByteArray(0)

    override fun transactionMerkle(
        txidInternal: ByteArray,
        height: Int,
    ): MerkleProof = error("not used by karma")

    override fun coinbaseProof(height: Int): CoinbaseProof = error("not used by karma")

    override fun blockHeaders(
        startHeight: Int,
        count: Int,
    ): List<ByteArray> = error("not used by karma")
}

/** Builds a real (via `bitcoin-kmp`'s own transaction-building API, not hand-rolled bytes) P2WPKH-
 * style transaction with a single input whose witness stack is `[fakeSignature, pubkey]` - a real
 * signature isn't needed since [ElectrumTimeAnchorSource] never verifies one, only scans for the
 * pubkey as the witness's second stack item (see [BitcoinAddressDerivation]'s doc comment). */
private fun buildSpendingTransaction(
    spenderPubkey: Secp256k1PublicKey,
    seed: Byte = 1,
): Transaction {
    val previousTxId = TxId(ByteArray(32) { seed })
    val outPoint = OutPoint(previousTxId, 0L)
    val fakeSignature = ByteVector(ByteArray(71) { 0x30 })
    val witness = ScriptWitness(listOf(fakeSignature, ByteVector(spenderPubkey.bytes)))
    val txIn = TxIn(outPoint, ByteVector.empty, TxIn.SEQUENCE_FINAL, witness)
    val txOut = TxOut(Satoshi(1_000L), ByteVector(byteArrayOf(0x6a))) // trivial OP_RETURN-shaped output
    return Transaction(version = 2L, txIn = listOf(txIn), txOut = listOf(txOut), lockTime = 0L)
}

/** Builds a transaction that spends from an UNRELATED key - used to prove non-matching candidates
 * are correctly skipped. */
private fun buildUnrelatedTransaction(seed: Byte): Transaction =
    buildSpendingTransaction(Secp256k1KeyPair.generate().publicKey, seed)

private fun anchorSource(rpc: ElectrumRpc): ElectrumTimeAnchorSource =
    ElectrumTimeAnchorSource(rpc, maxHistoryEntriesScanned = 2_000)

class ElectrumTimeAnchorSourceTest :
    FunSpec({
        test("finds a real P2WPKH-spending transaction built via bitcoin-kmp's own transaction API") {
            val pubkey = Secp256k1KeyPair.generate().publicKey
            val scriptHash = BitcoinAddressDerivation.electrumScriptHash(pubkey)
            val tx = buildSpendingTransaction(pubkey)
            val rawTxBytes = Transaction.write(tx)
            val txHash = ByteArray(32) { 0x11 } // arbitrary Electrum-protocol tx_hash key for the fake

            val rpc =
                FakeElectrumRpc(
                    historyByScriptHash = mapOf(scriptHash.toHex() to listOf(HistoryEntry(txHash, height = 500))),
                    rawTxByHash = mapOf(txHash.toHex() to rawTxBytes),
                )

            val result = anchorSource(rpc).findFirstOutgoingTransaction(pubkey)

            result.shouldBeInstanceOf<TimeAnchorLookupResult.Found>()
            val found = result as TimeAnchorLookupResult.Found
            found.genesisBlockHeight shouldBe 500
            found.genesisTxid.toHex() shouldBe
                tx.hash.value
                    .toByteArray()
                    .toHex()
        }

        test("multiple candidates - the earliest (lowest height) match wins") {
            val pubkey = Secp256k1KeyPair.generate().publicKey
            val scriptHash = BitcoinAddressDerivation.electrumScriptHash(pubkey)

            val earlierTx = buildSpendingTransaction(pubkey, seed = 1)
            val laterTx = buildSpendingTransaction(pubkey, seed = 2)
            val earlierHash = ByteArray(32) { 0x22 }
            val laterHash = ByteArray(32) { 0x33 }

            val rpc =
                FakeElectrumRpc(
                    historyByScriptHash =
                        mapOf(
                            scriptHash.toHex() to
                                listOf(
                                    // Deliberately listed out of ascending order - the source must
                                    // sort by height itself, not trust delivery order.
                                    HistoryEntry(laterHash, height = 900),
                                    HistoryEntry(earlierHash, height = 300),
                                ),
                        ),
                    rawTxByHash =
                        mapOf(
                            earlierHash.toHex() to Transaction.write(earlierTx),
                            laterHash.toHex() to Transaction.write(laterTx),
                        ),
                )

            val result = anchorSource(rpc).findFirstOutgoingTransaction(pubkey)

            result.shouldBeInstanceOf<TimeAnchorLookupResult.Found>()
            val found = result as TimeAnchorLookupResult.Found
            found.genesisBlockHeight shouldBe 300
            found.genesisTxid.toHex() shouldBe
                earlierTx.hash.value
                    .toByteArray()
                    .toHex()
        }

        test("no matching candidate yields NotFound") {
            val pubkey = Secp256k1KeyPair.generate().publicKey
            val scriptHash = BitcoinAddressDerivation.electrumScriptHash(pubkey)
            val unrelatedTx = buildUnrelatedTransaction(seed = 1)
            val txHash = ByteArray(32) { 0x44 }

            val rpc =
                FakeElectrumRpc(
                    historyByScriptHash = mapOf(scriptHash.toHex() to listOf(HistoryEntry(txHash, height = 200))),
                    rawTxByHash = mapOf(txHash.toHex() to Transaction.write(unrelatedTx)),
                )

            anchorSource(rpc).findFirstOutgoingTransaction(pubkey) shouldBe TimeAnchorLookupResult.NotFound
        }

        test("an empty history yields NotFound") {
            val pubkey = Secp256k1KeyPair.generate().publicKey
            val rpc = FakeElectrumRpc()

            anchorSource(rpc).findFirstOutgoingTransaction(pubkey) shouldBe TimeAnchorLookupResult.NotFound
        }

        test("unconfirmed (height <= 0) history entries are never treated as a genesis candidate") {
            val pubkey = Secp256k1KeyPair.generate().publicKey
            val scriptHash = BitcoinAddressDerivation.electrumScriptHash(pubkey)
            val tx = buildSpendingTransaction(pubkey)
            val txHash = ByteArray(32) { 0x55 }

            val rpc =
                FakeElectrumRpc(
                    historyByScriptHash =
                        mapOf(
                            scriptHash.toHex() to
                                listOf(HistoryEntry(txHash, height = 0), HistoryEntry(txHash, height = -1)),
                        ),
                    rawTxByHash = mapOf(txHash.toHex() to Transaction.write(tx)),
                )

            anchorSource(rpc).findFirstOutgoingTransaction(pubkey) shouldBe TimeAnchorLookupResult.NotFound
        }

        test("a simulated RPC failure yields LookupFailed - never silently NotFound") {
            val pubkey = Secp256k1KeyPair.generate().publicKey
            val rpc = FakeElectrumRpc(failHistory = true)

            val result = anchorSource(rpc).findFirstOutgoingTransaction(pubkey)

            result.shouldBeInstanceOf<TimeAnchorLookupResult.LookupFailed>()
        }

        test("a simulated raw-transaction-fetch failure yields LookupFailed") {
            val pubkey = Secp256k1KeyPair.generate().publicKey
            val scriptHash = BitcoinAddressDerivation.electrumScriptHash(pubkey)
            val txHash = ByteArray(32) { 0x66 }

            val rpc =
                FakeElectrumRpc(
                    historyByScriptHash = mapOf(scriptHash.toHex() to listOf(HistoryEntry(txHash, height = 100))),
                    failRawTx = true,
                )

            val result = anchorSource(rpc).findFirstOutgoingTransaction(pubkey)

            result.shouldBeInstanceOf<TimeAnchorLookupResult.LookupFailed>()
        }

        test("history longer than maxHistoryEntriesScanned is capped - a match beyond the cap is not found") {
            val pubkey = Secp256k1KeyPair.generate().publicKey
            val scriptHash = BitcoinAddressDerivation.electrumScriptHash(pubkey)
            val cap = 3

            // cap+1 unrelated entries at the earliest heights, then the real match at a later
            // height - the cap must exclude it.
            val unrelatedEntries =
                (1..cap).map { i ->
                    val tx = buildUnrelatedTransaction(seed = i.toByte())
                    val hash = ByteArray(32) { i.toByte() }
                    hash to Transaction.write(tx) to i
                }
            val matchTx = buildSpendingTransaction(pubkey, seed = 99)
            val matchHash = ByteArray(32) { 0x77 }

            val history =
                unrelatedEntries.map { (pair, height) -> HistoryEntry(pair.first, height) } +
                    HistoryEntry(matchHash, height = cap + 1)
            val rawTxByHash =
                unrelatedEntries.associate { (pair, _) -> pair.first.toHex() to pair.second } +
                    mapOf(matchHash.toHex() to Transaction.write(matchTx))

            val rpc =
                FakeElectrumRpc(
                    historyByScriptHash = mapOf(scriptHash.toHex() to history),
                    rawTxByHash = rawTxByHash,
                )
            val source =
                ElectrumTimeAnchorSource(rpc, maxHistoryEntriesScanned = cap)

            source.findFirstOutgoingTransaction(pubkey) shouldBe TimeAnchorLookupResult.NotFound
        }

        test("history within maxHistoryEntriesScanned still finds the match") {
            val pubkey = Secp256k1KeyPair.generate().publicKey
            val scriptHash = BitcoinAddressDerivation.electrumScriptHash(pubkey)
            val tx = buildSpendingTransaction(pubkey, seed = 42)
            val txHash = ByteArray(32) { 0x88.toByte() }

            val rpc =
                FakeElectrumRpc(
                    historyByScriptHash = mapOf(scriptHash.toHex() to listOf(HistoryEntry(txHash, height = 1))),
                    rawTxByHash = mapOf(txHash.toHex() to Transaction.write(tx)),
                )
            val source = ElectrumTimeAnchorSource(rpc, maxHistoryEntriesScanned = 3)

            val result = source.findFirstOutgoingTransaction(pubkey)

            result.shouldBeInstanceOf<TimeAnchorLookupResult.Found>()
        }

        test("currentChainTipHeight delegates to the rpc and returns its value") {
            val rpc = FakeElectrumRpc(tip = 123_456)

            anchorSource(rpc).currentChainTipHeight() shouldBe 123_456
        }

        test("currentChainTipHeight throws (never returns a placeholder) when the rpc fails") {
            val failingRpc =
                object : FailingTipRpc() {
                    override fun tipHeight(): Int = throw ElectrumRpcException("simulated failure")
                }

            shouldThrow<ElectrumRpcException> { anchorSource(failingRpc).currentChainTipHeight() }
        }

        test("currentChainTipHeight's thrown exception never carries the rpc's raw message") {
            // A raw ElectrumRpcException.message can embed a compromised/misbehaving Electrum
            // server's own response text (see BoundedElectrumClient.tipHeight's "... response missing
            // height: $response" message) - that text must never reach a caller, let alone
            // KarmaAnchorCache.currentClaimFor's KarmaAnchorResolutionException and, from there,
            // POST /api/karma's HTTP response body. Mirrors findFirstOutgoingTransaction's
            // identical sanitization for the genesis-lookup path.
            val secretLookingServerText = "attacker-controlled-response-fragment-should-never-leak"
            val failingRpc =
                object : FailingTipRpc() {
                    override fun tipHeight(): Int = throw ElectrumRpcException(secretLookingServerText)
                }

            val thrown = shouldThrow<ElectrumRpcException> { anchorSource(failingRpc).currentChainTipHeight() }

            thrown.message shouldNotContain secretLookingServerText
        }

        test("BoundedElectrumClient against an empty server list throws only when actually used, not on construction") {
            // Constructing must not throw or attempt any connection - see BoundedElectrumClient's doc
            // comment on lazy connection. Only an actual call touches the network (or, here, fails
            // immediately because there is nothing configured to connect to).
            val rpc = BoundedElectrumClient(emptyList(), null)

            shouldThrow<ElectrumRpcException> { rpc.scriptHashHistory(ByteArray(32)) }
        }

        test("ElectrumTimeAnchorSource's public no-arg constructor with PLACEHOLDER servers never throws by itself") {
            // Mirrors the previous test one layer up - BrowserServer.start() constructs this
            // unconditionally on every start, so it must never throw or block just by existing.
            ElectrumTimeAnchorSource()
        }

        test("using ElectrumServers.PLACEHOLDER end-to-end yields LookupFailed, never a silent NotFound") {
            val pubkey = Secp256k1KeyPair.generate().publicKey
            val source = ElectrumTimeAnchorSource(servers = ElectrumServers.PLACEHOLDER)

            val result = source.findFirstOutgoingTransaction(pubkey)

            result.shouldBeInstanceOf<TimeAnchorLookupResult.LookupFailed>()
        }

        test("several servers: the lowest height wins, a server that fails is skipped, one answer is enough") {
            val pubkey = Secp256k1KeyPair.generate().publicKey
            val scriptHash = BitcoinAddressDerivation.electrumScriptHash(pubkey)
            val early = buildSpendingTransaction(pubkey, seed = 1)
            val late = buildSpendingTransaction(pubkey, seed = 2)
            val earlyHash = ByteArray(32) { 0x44 }
            val lateHash = ByteArray(32) { 0x55 }

            fun server(
                tx: Transaction,
                hash: ByteArray,
                height: Int,
            ) = FakeElectrumRpc(
                historyByScriptHash = mapOf(scriptHash.toHex() to listOf(HistoryEntry(hash, height))),
                rawTxByHash = mapOf(hash.toHex() to Transaction.write(tx)),
            )

            val result =
                ElectrumTimeAnchorSource(
                    listOf(
                        server(late, lateHash, 900),
                        FakeElectrumRpc(failHistory = true),
                        server(early, earlyHash, 300),
                    ),
                ).findFirstOutgoingTransaction(pubkey)
            (result as TimeAnchorLookupResult.Found).genesisBlockHeight shouldBe 300

            // one failing and one that answers "nothing": a real NotFound, not a failure
            ElectrumTimeAnchorSource(listOf(FakeElectrumRpc(failHistory = true), FakeElectrumRpc()))
                .findFirstOutgoingTransaction(pubkey) shouldBe TimeAnchorLookupResult.NotFound
            // nobody answered
            ElectrumTimeAnchorSource(listOf(FakeElectrumRpc(failHistory = true), FakeElectrumRpc(failHistory = true)))
                .findFirstOutgoingTransaction(pubkey)
                .shouldBeInstanceOf<TimeAnchorLookupResult.LookupFailed>()
        }

        test("only a native P2WPKH spend is a candidate: three witness items or a scriptSig are not") {
            val pubkey = Secp256k1KeyPair.generate().publicKey
            val scriptHash = BitcoinAddressDerivation.electrumScriptHash(pubkey)

            fun source(
                witnessItems: List<ByteVector>,
                scriptSig: ByteVector,
            ): ElectrumTimeAnchorSource {
                val txIn =
                    TxIn(
                        OutPoint(TxId(ByteArray(32) { 1 }), 0L),
                        scriptSig,
                        TxIn.SEQUENCE_FINAL,
                        ScriptWitness(witnessItems),
                    )
                val tx =
                    Transaction(2L, listOf(txIn), listOf(TxOut(Satoshi(1_000L), ByteVector(byteArrayOf(0x6a)))), 0L)
                val hash = ByteArray(32) { 0x66 }
                return ElectrumTimeAnchorSource(
                    FakeElectrumRpc(
                        historyByScriptHash = mapOf(scriptHash.toHex() to listOf(HistoryEntry(hash, 500))),
                        rawTxByHash = mapOf(hash.toHex() to Transaction.write(tx)),
                    ),
                )
            }
            val sig = ByteVector(ByteArray(71) { 0x30 })
            val key = ByteVector(pubkey.bytes)
            source(
                listOf(sig, key),
                ByteVector.empty,
            ).findFirstOutgoingTransaction(pubkey).shouldBeInstanceOf<TimeAnchorLookupResult.Found>()
            source(
                listOf(ByteVector(ByteArray(3)), sig, key),
                ByteVector.empty,
            ).findFirstOutgoingTransaction(pubkey) shouldBe
                TimeAnchorLookupResult.NotFound
            source(
                listOf(sig, key),
                ByteVector(byteArrayOf(0x16, 0x00, 0x14)),
            ).findFirstOutgoingTransaction(pubkey) shouldBe
                TimeAnchorLookupResult.NotFound
        }

        test(
            "the anchor tip is the lowest server tip minus five, never below the genesis; a lone failure does not hide it",
        ) {
            val failing =
                object : FailingTipRpc() {
                    override fun tipHeight(): Int = throw ElectrumRpcException("down")
                }
            val source =
                ElectrumTimeAnchorSource(
                    listOf(FakeElectrumRpc(tip = 1_000_100), FakeElectrumRpc(tip = 1_000_040), failing),
                )
            source.currentChainTipHeight() shouldBe 1_000_040
            source.anchorTipHeight(genesisHeight = 500_000) shouldBe 1_000_035
            // a genesis in the last blocks: the tip is clamped to it, t = 0 and no exception
            source.anchorTipHeight(genesisHeight = 1_000_039) shouldBe 1_000_039
            source.anchorTipHeight(genesisHeight = 1_000_040) shouldBe 1_000_040

            val broken =
                object : FailingTipRpc() {
                    override fun tipHeight(): Int = throw ElectrumRpcException("secret server text 10.0.0.7")
                }
            val failure =
                shouldThrow<ElectrumRpcException> { ElectrumTimeAnchorSource(listOf(broken)).anchorTipHeight(0) }
            failure.message shouldBe "Electrum chain-tip lookup failed"
        }

        test("the chain time is the little-endian timestamp at offset 68 of the tip header") {
            fun header(
                time: Long,
                size: Int = 80,
            ) = ByteArray(size).also { bytes ->
                if (size >= 72) for (i in 0 until 4) bytes[68 + i] = (time shr (8 * i)).toByte()
            }

            fun serving(headers: List<ByteArray>) =
                object : FailingTipRpc() {
                    override fun tipHeight() = 900_000

                    override fun blockHeaders(
                        startHeight: Int,
                        count: Int,
                    ): List<ByteArray> {
                        startHeight shouldBe 900_000
                        count shouldBe 1
                        return headers
                    }
                }

            anchorSource(serving(listOf(header(1_800_000_000)))).currentChainTipEpochSecond() shouldBe 1_800_000_000L
            // above Int.MAX_VALUE: unsigned
            anchorSource(serving(listOf(header(4_000_000_000)))).currentChainTipEpochSecond() shouldBe 4_000_000_000L
            // a broken server is skipped
            ElectrumTimeAnchorSource(listOf(serving(emptyList()), serving(listOf(header(1_800_000_001)))))
                .currentChainTipEpochSecond() shouldBe 1_800_000_001L
            for (bad in listOf(
                emptyList(),
                listOf(header(1, 79)),
                listOf(header(1_800_000_000, 81)),
                listOf(header(5)),
            )) {
                val failure =
                    shouldThrow<ElectrumRpcException> { anchorSource(serving(bad)).currentChainTipEpochSecond() }
                failure.message shouldBe "Electrum chain time lookup failed"
            }
        }
    })
