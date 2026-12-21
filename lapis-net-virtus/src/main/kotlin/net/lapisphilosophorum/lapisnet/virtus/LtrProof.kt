package net.lapisphilosophorum.lapisnet.virtus

/** Number of bytes in a Bitcoin transaction id. */
private const val BTC_TXID_SIZE = 32

/** Defense-in-depth sanity cap on [OnChainProof.outputIndex] - NOT a real Bitcoin consensus rule.
 * A real Bitcoin transaction can, in principle, have far more outputs than this, but nothing in
 * this project's own OP_RETURN payment convention (see the Virtus spec note) ever legitimately
 * needs anywhere near this many - the cap exists purely to keep a decoded [OnChainProof] a small,
 * bounded value even before any real chain lookup happens. See [OnChainProof]'s class doc comment. */
private const val MAX_STRUCTURAL_OUTPUT_INDEX = 100_000

/**
 * A cryptographic proof binding an [net.lapisphilosophorum.lapisnet.virtus.LtrRecord] to a real
 * Bitcoin payment. Sealed so every implementation is enumerable at compile time - see
 * [net.lapisphilosophorum.lapisnet.virtus.LtrRecordCodec]'s `proofType` byte, which switches on
 * the concrete type. Two implementations exist, per the Virtus spec note's "Zwei Zahlungswege"
 * section: [OnChainProof] (`proofType = 1`, shape-checked here, verified against the chain by
 * [OnChainProofVerifier]) and [net.lapisphilosophorum.lapisnet.virtus.LightningProof] (`proofType = 2`,
 * V0.6 - fully cryptographically verified, including in the gossip hot path, see that class's and
 * [net.lapisphilosophorum.lapisnet.virtus.LightningProofVerifier]'s doc comments). Adding either
 * meant adding a new `proofType` case to the codec, not changing this interface's shape.
 */
sealed interface LtrProof

/**
 * A structural claim that an on-chain Bitcoin transaction output at ([btcTxid], [outputIndex])
 * paid a Virtus/LTR boost into existence, per the "B. On-Chain Bitcoin mit OP_RETURN" payment path
 * described in the Virtus spec note.
 *
 * **This class validates SHAPE ONLY - constructing it proves nothing.** Whether the transaction exists, pays the
 * claimed view enough and binds the record is checked afterwards, off the gossip path, by [OnChainProofVerifier]
 * (format: [OnChainCommitment]). Until that succeeds the record carries no weight (see [LtrProofStatusProvider]).
 *
 * **Byte order of [btcTxid]: internal/wire order**, i.e. `Transaction.hash`, the REVERSE of the hex that block
 * explorers show.
 */
class OnChainProof(
    btcTxid: ByteArray,
    val outputIndex: Int,
) : LtrProof {
    private val storedTxid: ByteArray = btcTxid.copyOf()

    /** The claimed Bitcoin transaction id, in internal/wire byte order (see this class's doc
     * comment) - not verified by this class. Returns a fresh copy on every access. */
    val btcTxid: ByteArray get() = storedTxid.copyOf()

    init {
        require(storedTxid.size == BTC_TXID_SIZE) { "btcTxid must be exactly $BTC_TXID_SIZE bytes" }
        require(outputIndex in 0..MAX_STRUCTURAL_OUTPUT_INDEX) {
            "outputIndex must be in 0..$MAX_STRUCTURAL_OUTPUT_INDEX (structural sanity cap, not a Bitcoin consensus " +
                "rule), was $outputIndex"
        }
    }

    override fun equals(other: Any?): Boolean =
        other is OnChainProof && storedTxid.contentEquals(other.storedTxid) && outputIndex == other.outputIndex

    override fun hashCode(): Int {
        var result = storedTxid.contentHashCode()
        result = 31 * result + outputIndex
        return result
    }

    override fun toString(): String = "OnChainProof(btcTxid=${storedTxid.toHexPreview()}, outputIndex=$outputIndex)"

    companion object {
        /** See this class's doc comment on why this is a sanity cap, not a consensus rule. */
        const val MAX_OUTPUT_INDEX = MAX_STRUCTURAL_OUTPUT_INDEX
    }
}

/** Short, non-sensitive hex preview for [OnChainProof.toString] - a txid is public on-chain data
 * once broadcast, unlike a private key or signature, so unlike [LtrRecord.signature] there is no
 * "never log this" concern here; this is still truncated purely to keep toString() output compact. */
private fun ByteArray.toHexPreview(): String = take(8).joinToString("") { "%02x".format(it) } + "…"
