package net.lapisphilosophorum.lapisnet.chain

/** One entry of `blockchain.scripthash.get_history`. [txidInternal] is in internal/wire byte order (the order of
 * `Transaction.hash`), NOT the reversed order block explorers show. A [height] of `0` or less means unconfirmed. */
class HistoryEntry(
    txidInternal: ByteArray,
    val height: Int,
) {
    private val storedTxid: ByteArray = txidInternal.copyOf()
    val txidInternal: ByteArray get() = storedTxid.copyOf()

    override fun equals(other: Any?): Boolean =
        other is HistoryEntry && height == other.height && storedTxid.contentEquals(other.storedTxid)

    override fun hashCode(): Int = 31 * height + storedTxid.contentHashCode()

    override fun toString(): String = "HistoryEntry(height=$height)"
}

/** `blockchain.transaction.get_merkle`, with every hash already turned into internal byte order. */
class MerkleProof(
    val blockHeight: Int,
    val pos: Int,
    val branchInternal: List<ByteArray>,
)

/**
 * `blockchain.transaction.id_from_pos(height, 0, merkle=true)`: the coinbase transaction of a block and its merkle
 * branch (position 0), hashes in internal byte order. Its branch length is the real depth of the block's merkle
 * tree, which is what rules out an inner node posing as a transaction (CVE-2017-12842).
 */
class CoinbaseProof(
    txidInternal: ByteArray,
    val branchInternal: List<ByteArray>,
) {
    private val storedTxid: ByteArray = txidInternal.copyOf()
    val txidInternal: ByteArray get() = storedTxid.copyOf()
}

/** Any failure of an Electrum call. The message never contains server data. */
open class ElectrumRpcException(
    message: String,
    cause: Throwable? = null,
) : RuntimeException(message, cause)

/** The server's answer says it does not know the transaction. Never a proof that it does not exist. */
class TxNotFoundException(
    message: String,
) : ElectrumRpcException(message)

/** The script has more history entries than the client accepts. */
class HistoryTooLargeException(
    message: String,
) : ElectrumRpcException(message)

/**
 * The calls this project needs from an Electrum server. All transaction ids are in internal byte order. A server
 * is NOT trusted: callers verify what they get (see [BlockHeaders], [MerkleVerifier]).
 */
interface ElectrumRpc : AutoCloseable {
    /** [scriptHash] is [BitcoinAddressDerivation.electrumScriptHashOfScript]'s output, sent as is (hex). */
    fun scriptHashHistory(scriptHash: ByteArray): List<HistoryEntry>

    fun rawTransaction(txidInternal: ByteArray): ByteArray

    fun transactionMerkle(
        txidInternal: ByteArray,
        height: Int,
    ): MerkleProof

    /** The coinbase transaction of the block at [height] with its merkle branch. */
    fun coinbaseProof(height: Int): CoinbaseProof

    /** Up to [count] consecutive 80-byte headers from [startHeight]; fewer if the chain ends before. */
    fun blockHeaders(
        startHeight: Int,
        count: Int,
    ): List<ByteArray>

    fun tipHeight(): Int

    /**
     * Drops the current connection and moves on to the next server, without closing this object. Used when an
     * answer was wrong or a call hangs. Must be safe to call from another thread while a call is blocked.
     */
    fun dropConnection() {}

    /**
     * Aborts the call in flight AND keeps this client from trying further servers for it (a watchdog's request).
     * Must be safe to call from another thread. Defaults to [dropConnection].
     */
    fun cancelCurrentCall() = dropConnection()

    /**
     * Called once before a verification job starts, before its watchdog can run; clears a stale cancel. Returns a
     * token for [cancelJob].
     */
    fun beginJob(): Long = 0

    /** Like [cancelCurrentCall], but only if the job that [token] belongs to is still the current one. */
    fun cancelJob(token: Long) = cancelCurrentCall()

    /**
     * Index of the configured server that answers the current call; reading it right before [dropConnection] tells
     * who gave the answer. A client with one server (or one that cannot tell) returns 0.
     */
    val currentServerIndex: Int get() = 0

    /** Closes for good. Safe to call from another thread while a call is blocked. */
    override fun close() {}
}
