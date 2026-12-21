package net.lapisphilosophorum.lapisnet.virtus

import fr.acinq.bitcoin.ByteVector
import fr.acinq.bitcoin.ByteVector32
import fr.acinq.bitcoin.OutPoint
import fr.acinq.bitcoin.Satoshi
import fr.acinq.bitcoin.Transaction
import fr.acinq.bitcoin.TxHash
import fr.acinq.bitcoin.TxIn
import fr.acinq.bitcoin.TxOut
import io.ipfs.cid.Cid
import io.ipfs.multihash.Multihash
import net.lapisphilosophorum.lapisnet.chain.BitcoinAddressDerivation
import net.lapisphilosophorum.lapisnet.chain.BlockHeaders
import net.lapisphilosophorum.lapisnet.chain.CoinbaseProof
import net.lapisphilosophorum.lapisnet.chain.ElectrumRpc
import net.lapisphilosophorum.lapisnet.chain.ElectrumRpcException
import net.lapisphilosophorum.lapisnet.chain.HistoryEntry
import net.lapisphilosophorum.lapisnet.chain.HistoryTooLargeException
import net.lapisphilosophorum.lapisnet.chain.MerkleProof
import net.lapisphilosophorum.lapisnet.chain.TxNotFoundException
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
import java.math.BigInteger
import java.security.MessageDigest

internal const val EASY_BITS = 0x207fffffL
internal val EASY_FLOOR: BigInteger = BlockHeaders.targetFromBits(EASY_BITS)!!
internal const val BLOCK_TIME = 1_800_000_000L

internal fun chainCid(seed: Byte = 1): Cid =
    Cid.buildCidV1(Cid.Codec.Raw, Multihash.Type.sha2_256, ByteArray(32) { seed })

private fun dsha(bytes: ByteArray): ByteArray {
    val sha = MessageDigest.getInstance("SHA-256")
    return sha.digest(sha.digest(bytes))
}

private fun le32(value: Long): ByteArray = ByteArray(4) { (value shr (8 * it)).toByte() }

/** One payment of a boost, with its block and the six headers on top of it. */
internal class Payment(
    val payer: Secp256k1KeyPair = Secp256k1KeyPair.generate(),
    val viewId: Secp256k1KeyPair = Secp256k1KeyPair.generate(),
    val cid: Cid = chainCid(),
    val amountSat: Long = 1_000,
    val nonce: ByteArray = ByteArray(8) { 7 },
    recipientScript: ByteArray? = null,
    bindings: List<ByteArray>? = null,
    val height: Int = 900_000,
    headerCount: Int = 6,
    bits: Long = EASY_BITS,
    /** A block with four transactions: the payment sits at position 0 of a tree of depth 2. */
    deepTree: Boolean = false,
) {
    private val script = recipientScript ?: OnChainCommitment.paymentScriptPubKey(viewId.publicKey)
    private val bindingScripts =
        bindings
            ?: listOf(
                OnChainCommitment.opReturnScript(
                    OnChainCommitment.payload(cid, viewId.publicKey, payer.publicKey, nonce),
                ),
            )
    private val transaction =
        Transaction(
            version = 2,
            txIn =
                listOf(
                    TxIn(OutPoint(TxHash(ByteVector32(dsha(nonce + script + cid.toBytes()))), 0L), 0xffffffffL),
                ),
            txOut =
                listOf(TxOut(Satoshi(amountSat), ByteVector(script))) +
                    bindingScripts.map { TxOut(Satoshi(0), ByteVector(it)) },
            lockTime = 0L,
        )
    val raw: ByteArray = Transaction.write(transaction)
    val txid: ByteArray = transaction.hash.value.toByteArray()
    val scriptHash: ByteArray = BitcoinAddressDerivation.electrumScriptHashOfScript(script)

    private val other = ByteArray(32) { 9 }
    private val upper = ByteArray(32) { 5 }
    val branch: List<ByteArray> = if (deepTree) listOf(other, upper) else listOf(other)

    /** What a server that hides the depth of the tree says about the coinbase: the inner node as a leaf. */
    val shallowCoinbase: Pair<ByteArray, List<ByteArray>> = dsha(txid + other) to listOf(upper)
    private val root = if (deepTree) dsha(dsha(txid + other) + upper) else dsha(txid + other)
    val headers: List<ByteArray> =
        buildList {
            var previous = ByteArray(32) { 3 }
            var merkle = root
            repeat(headerCount) { index ->
                var headerNonce = 0L
                var header: ByteArray
                do {
                    header =
                        le32(1) + previous + merkle + le32(BLOCK_TIME + index * 600) + le32(bits) +
                        le32(headerNonce++)
                } while (bits == EASY_BITS && !BlockHeaders.meetsOwnTarget(BlockHeaders.parse(header)))
                add(header)
                previous = dsha(header)
                merkle = ByteArray(32) { index.toByte() }
            }
        }

    fun record(
        value: Long = amountSat * 1_000,
        outputIndex: Int = 0,
        timestamp: Long = BLOCK_TIME - 600,
        recordPayer: Secp256k1KeyPair = payer,
        recordNonce: ByteArray = nonce,
    ): LtrRecord =
        LtrRecord.create(
            recordPayer,
            cid,
            viewId.publicKey,
            initialValueMsat = value,
            proof = OnChainProof(txid, outputIndex),
            nonce = recordNonce,
            timestampSeconds = timestamp,
        )
}

internal class FakeElectrumRpc(
    vararg payments: Payment,
) : ElectrumRpc {
    private val payments = payments.toList()
    var calls = 0
    var closed = false
    var down = false
    var lieAboutTransaction = false
    var lieAboutMerkle = false
    var historyTooLarge = false
    var hideFromHistory = false

    /** The coinbase proof of a server that lets an inner merkle node pass as a transaction. */
    var hideTreeDepth = false
    var unknown = false

    /** `null`: mined; `0`: still in the mempool. */
    var reportedHeight: Int? = null
    var hangMillis = 0L

    private fun <T> answer(block: () -> T): T {
        calls++
        if (hangMillis > 0) Thread.sleep(hangMillis)
        if (down) throw ElectrumRpcException("down")
        return block()
    }

    private fun byTxid(txid: ByteArray): Payment =
        payments.firstOrNull { it.txid.contentEquals(txid) } ?: throw TxNotFoundException("not found")

    override fun rawTransaction(txidInternal: ByteArray): ByteArray =
        answer {
            if (unknown) throw TxNotFoundException("not found")
            val payment = byTxid(txidInternal)
            if (lieAboutTransaction) Payment(nonce = ByteArray(8) { 1 }).raw else payment.raw
        }

    override fun scriptHashHistory(scriptHash: ByteArray): List<HistoryEntry> =
        answer {
            if (historyTooLarge) throw HistoryTooLargeException("too large")
            if (hideFromHistory) return@answer emptyList()
            payments
                .filter { it.scriptHash.contentEquals(scriptHash) }
                .map { HistoryEntry(it.txid, reportedHeight ?: it.height) }
        }

    override fun transactionMerkle(
        txidInternal: ByteArray,
        height: Int,
    ): MerkleProof =
        answer {
            val payment = byTxid(txidInternal)
            val branch = if (lieAboutMerkle) listOf(ByteArray(32)) else payment.branch
            MerkleProof(height, 0, branch)
        }

    /** The payment stands in for the coinbase: it sits at position 0, so its branch is the coinbase branch. */
    override fun coinbaseProof(height: Int): CoinbaseProof =
        answer {
            val payment = payments.first { it.height == height }
            if (hideTreeDepth) {
                CoinbaseProof(payment.shallowCoinbase.first, payment.shallowCoinbase.second)
            } else {
                CoinbaseProof(payment.txid, payment.branch)
            }
        }

    override fun blockHeaders(
        startHeight: Int,
        count: Int,
    ): List<ByteArray> = answer { payments.first { it.height == startHeight }.headers.take(count) }

    override fun tipHeight(): Int = answer { payments.maxOf { it.height } + 5 }

    override fun close() {
        closed = true
    }
}

/** For tests of everything around the verifier: every proof counts. */
internal val AllVerifiedProvider =
    LtrProofStatusProvider { record ->
        ProofStatus(
            if (record.proof is LightningProof) ProofCheckReason.LIGHTNING else ProofCheckReason.VERIFIED_ONCHAIN,
        )
    }

/** Two servers behind one client: [dropConnection] moves on to the next one, like the real client does. */
internal class SwitchingRpc(
    private vararg val servers: ElectrumRpc,
) : ElectrumRpc {
    private var index = 0
    private val current get() = servers[index % servers.size]

    override val currentServerIndex: Int get() = index % servers.size

    override fun scriptHashHistory(scriptHash: ByteArray) = current.scriptHashHistory(scriptHash)

    override fun rawTransaction(txidInternal: ByteArray) = current.rawTransaction(txidInternal)

    override fun transactionMerkle(
        txidInternal: ByteArray,
        height: Int,
    ) = current.transactionMerkle(txidInternal, height)

    override fun coinbaseProof(height: Int) = current.coinbaseProof(height)

    override fun blockHeaders(
        startHeight: Int,
        count: Int,
    ) = current.blockHeaders(startHeight, count)

    override fun tipHeight() = current.tipHeight()

    override fun dropConnection() {
        index++
    }
}

/**
 * Like [SwitchingRpc], but the second server can be unreachable: the connect loop then falls back to the first one,
 * as [net.lapisphilosophorum.lapisnet.chain.BoundedElectrumClient] does.
 */
internal class FallbackRpc(
    private val first: ElectrumRpc,
    private val second: ElectrumRpc,
) : ElectrumRpc {
    var secondDown = false
    private var index = 0

    override val currentServerIndex: Int get() = if (index % 2 == 1 && !secondDown) 1 else 0
    private val current get() = if (currentServerIndex == 1) second else first

    override fun scriptHashHistory(scriptHash: ByteArray) = current.scriptHashHistory(scriptHash)

    override fun rawTransaction(txidInternal: ByteArray) = current.rawTransaction(txidInternal)

    override fun transactionMerkle(
        txidInternal: ByteArray,
        height: Int,
    ) = current.transactionMerkle(txidInternal, height)

    override fun coinbaseProof(height: Int) = current.coinbaseProof(height)

    override fun blockHeaders(
        startHeight: Int,
        count: Int,
    ) = current.blockHeaders(startHeight, count)

    override fun tipHeight() = current.tipHeight()

    override fun dropConnection() {
        index++
    }
}
