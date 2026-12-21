package net.lapisphilosophorum.lapisnet.chain

import java.math.BigInteger
import java.security.MessageDigest
import java.util.TreeMap
import java.util.concurrent.CountDownLatch

/** A target so easy that mining a header takes about two hash attempts. */
const val EASY_BITS = 0x207fffffL

/** The target of [EASY_BITS]: what a test hands in as the difficulty floor. */
val EASY_FLOOR: BigInteger = BlockHeaders.targetFromBits(EASY_BITS)!!

/** Base of the block times of a [FakeChain]: block `h` has the time `FAKE_BLOCK_TIME + h * 600 + salt`. */
const val FAKE_BLOCK_TIME = 1_800_000_000L

private const val MAX_NONCE_TRIES = 20_000L

private fun dsha(bytes: ByteArray): ByteArray {
    val sha = MessageDigest.getInstance("SHA-256")
    return sha.digest(sha.digest(bytes))
}

private fun le32(value: Long): ByteArray = ByteArray(4) { (value shr (8 * it)).toByte() }

private fun ByteArray.hex(): String = joinToString("") { "%02x".format(it) }

/**
 * A miniature, self-consistent chain for tests: segments of mined block headers (at [bits], by default
 * [EASY_BITS]) whose merkle roots are those of the transactions registered per block. Hashes are in internal byte
 * order, like everywhere in [ElectrumRpc]. Segments are independent: a test builds one around a "genesis" height and
 * one around a "tip" height, which is all a Karma anchor check ever asks for.
 *
 * [salt] changes every time and every coinbase, so that two chains with different salts are two different chains
 * with the same shape (two servers that contradict each other).
 */
class FakeChain(
    val salt: Int = 0,
    val bits: Long = EASY_BITS,
) {
    /** Raw 80-byte headers by height; a test may replace entries to forge. */
    val headers = TreeMap<Int, ByteArray>()

    /** Transactions of a block by height, the coinbase first. */
    val blocks = HashMap<Int, MutableList<ByteArray>>()
    private val rawTransactions = HashMap<String, ByteArray>()
    private val heightOf = HashMap<String, Int>()
    private val history = HashMap<String, MutableList<Pair<ByteArray, Int>>>()

    /** What `blockchain.headers.subscribe` says. */
    var tip: Int = 0

    fun timeAt(height: Int): Long = FAKE_BLOCK_TIME + height * 600L + salt

    fun coinbaseTxid(height: Int): ByteArray = dsha("coinbase:$salt:$height".toByteArray())

    /**
     * Puts the transaction into the block at [height] (it must be mined afterwards by [mine], and only once per
     * height), indexes it under the Electrum scripthashes of [historyScripts]. [mined] `false` only stores the bytes
     * (for example a funding transaction nobody proves).
     */
    fun addTransaction(
        raw: ByteArray,
        txid: ByteArray,
        height: Int?,
        historyScripts: List<ByteArray> = emptyList(),
    ) {
        rawTransactions[txid.hex()] = raw
        if (height == null) return
        heightOf[txid.hex()] = height
        blocks.getOrPut(height) { mutableListOf(coinbaseTxid(height)) }.add(txid)
        for (script in historyScripts) {
            val scriptHash = BitcoinAddressDerivation.electrumScriptHashOfScript(script).hex()
            history.getOrPut(scriptHash) { mutableListOf() }.add(txid to height)
        }
    }

    fun merkleRoot(height: Int): ByteArray = merkleLevels(txsOf(height)).last().single()

    private fun txsOf(height: Int): List<ByteArray> = blocks[height] ?: listOf(coinbaseTxid(height))

    private fun merkleLevels(leaves: List<ByteArray>): List<List<ByteArray>> {
        val levels = mutableListOf(leaves)
        while (levels.last().size > 1) {
            val level = levels.last().let { if (it.size % 2 == 1) it + it.last() else it }
            levels += level.chunked(2).map { dsha(it[0] + it[1]) }
        }
        return levels
    }

    /** The merkle branch of position [pos] in the block at [height]. */
    fun branch(
        height: Int,
        pos: Int,
    ): List<ByteArray> {
        var index = pos
        val result = mutableListOf<ByteArray>()
        for (level in merkleLevels(txsOf(height)).dropLast(1)) {
            val padded = if (level.size % 2 == 1) level + level.last() else level
            result += padded[index xor 1]
            index = index ushr 1
        }
        return result
    }

    fun positionOf(
        height: Int,
        txid: ByteArray,
    ): Int = txsOf(height).indexOfFirst { it.contentEquals(txid) }

    /**
     * Mines the headers of [from]..[to] (inclusive) on top of each other. [bitsAt] and [timeAt] let a test forge a
     * single header; a header with bits so hard that [MAX_NONCE_TRIES] attempts do not meet them stays unmined,
     * so it misses its target (use `0x1d00ffff`).
     */
    fun mine(
        from: Int,
        to: Int,
        bitsAt: (Int) -> Long = { bits },
        timeAt: (Int) -> Long = ::timeAt,
    ) {
        var previous = ByteArray(32) { (from + salt).toByte() }
        for (height in from..to) {
            val root = merkleRoot(height)
            val headerBits = bitsAt(height)
            var nonce = 0L
            var header: ByteArray
            do {
                header = le32(1) + previous + root + le32(timeAt(height)) + le32(headerBits) + le32(nonce++)
            } while (nonce < MAX_NONCE_TRIES && !BlockHeaders.meetsOwnTarget(BlockHeaders.parse(header)))
            headers[height] = header
            previous = dsha(header)
        }
    }

    fun hashOf(height: Int): ByteArray = dsha(headers.getValue(height))

    fun raw(txid: ByteArray): ByteArray? = rawTransactions[txid.hex()]

    fun heightOfTx(txid: ByteArray): Int? = heightOf[txid.hex()]

    /** History by the scripthash as [BitcoinAddressDerivation.electrumScriptHashOfScript] gives it. */
    fun historyOf(scriptHash: ByteArray): List<Pair<ByteArray, Int>> =
        history[scriptHash.hex()]?.toList() ?: emptyList()
}

/**
 * An [ElectrumRpc] answering from a [FakeChain], with counters per method and fault injection: [down], a hang that
 * [cancelCurrentCall] ends, and hooks that rewrite an answer (a lying server).
 */
class FakeElectrumRpc(
    val chain: FakeChain,
) : ElectrumRpc {
    val calls = HashMap<String, Int>()

    /** Hex of every txid asked for with `rawTransaction`, in order. */
    val rawRequested: MutableList<String> = java.util.Collections.synchronizedList(mutableListOf())
    val totalCalls: Int get() = calls.values.sum()

    @Volatile
    var closed = false

    @Volatile
    var down = false

    /** Makes every call block until [cancelCurrentCall] or [close] (then it fails). */
    @Volatile
    var hang: CountDownLatch? = null

    /** Throws [TxNotFoundException] for every raw transaction and merkle proof. */
    var unknownTransactions = false
    var rawTransactionHook: ((ByteArray, ByteArray) -> ByteArray)? = null
    var headersHook: ((Int, Int, List<ByteArray>) -> List<ByteArray>)? = null
    var merkleHook: ((MerkleProof) -> MerkleProof)? = null
    var coinbaseHook: ((CoinbaseProof) -> CoinbaseProof)? = null
    var tipOverride: Int? = null
    var historyOverride: ((List<HistoryEntry>) -> List<HistoryEntry>)? = null
    var maxHistory: Int? = null

    private fun <T> answer(
        name: String,
        block: () -> T,
    ): T {
        synchronized(calls) { calls[name] = (calls[name] ?: 0) + 1 }
        hang?.let {
            it.await()
            throw ElectrumRpcException("cancelled")
        }
        if (down || closed) throw ElectrumRpcException("down")
        return block()
    }

    override fun scriptHashHistory(scriptHash: ByteArray): List<HistoryEntry> =
        answer("history") {
            val entries =
                chain.historyOf(scriptHash).map { (txid, height) -> HistoryEntry(txid, height) }
            maxHistory?.let { if (entries.size > it) throw HistoryTooLargeException("too large") }
            historyOverride?.invoke(entries) ?: entries
        }

    override fun rawTransaction(txidInternal: ByteArray): ByteArray =
        answer("raw") {
            rawRequested += txidInternal.joinToString("") { "%02x".format(it) }
            if (unknownTransactions) throw TxNotFoundException("not found")
            val raw = chain.raw(txidInternal) ?: throw TxNotFoundException("not found")
            rawTransactionHook?.invoke(txidInternal, raw) ?: raw
        }

    override fun transactionMerkle(
        txidInternal: ByteArray,
        height: Int,
    ): MerkleProof =
        answer("merkle") {
            if (unknownTransactions) throw TxNotFoundException("not found")
            val actual = chain.heightOfTx(txidInternal)
            if (actual == null || actual != height) throw TxNotFoundException("not in that block")
            val proof =
                MerkleProof(
                    height,
                    chain.positionOf(height, txidInternal),
                    chain.branch(height, chain.positionOf(height, txidInternal)),
                )
            merkleHook?.invoke(proof) ?: proof
        }

    override fun coinbaseProof(height: Int): CoinbaseProof =
        answer("coinbase") {
            val proof = CoinbaseProof(chain.coinbaseTxid(height), chain.branch(height, 0))
            coinbaseHook?.invoke(proof) ?: proof
        }

    override fun blockHeaders(
        startHeight: Int,
        count: Int,
    ): List<ByteArray> =
        answer("headers") {
            val result = mutableListOf<ByteArray>()
            var height = startHeight
            while (result.size < count) {
                result += chain.headers[height++] ?: break
            }
            headersHook?.invoke(startHeight, count, result) ?: result
        }

    override fun tipHeight(): Int = answer("tip") { tipOverride ?: chain.tip }

    override fun cancelCurrentCall() {
        hang?.countDown()
    }

    override fun dropConnection() {}

    override fun close() {
        closed = true
        hang?.countDown()
    }
}
