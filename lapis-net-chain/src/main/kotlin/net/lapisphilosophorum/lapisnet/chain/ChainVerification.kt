package net.lapisphilosophorum.lapisnet.chain

import java.math.BigInteger
import java.security.MessageDigest

private const val HEADER_SIZE = 80
private const val HASH_SIZE = 32

/** Number of chained proof-of-work headers (the transaction's block included) an on-chain proof needs. */
const val MIN_CONFIRMATIONS = 6

/**
 * Target of a real Bitcoin mainnet block: height 950000, hash
 * `000000000000000000010b93c9ea1c29fea277383f0f7d1f26de8b5802e885ff`, `bits` `0x17020f79`, time 1779141269
 * (May 2026). Checked against two independent explorers (mempool.space and blockstream.info, 2026-12-20), and the
 * proof of work of the 80 header bytes was recomputed locally.
 */
private val CHECKPOINT_TARGET: BigInteger = BigInteger.valueOf(0x020f79L).shiftLeft(8 * (0x17 - 3))

/**
 * The easiest target a header may have: four times [CHECKPOINT_TARGET], that is a quarter of the checkpoint's
 * difficulty. Forging a confirmed payment therefore costs mining several blocks at no less than that difficulty.
 * A real drop of the mainnet difficulty below a quarter would make proofs uncheckable (fail closed) until this
 * constant is raised.
 */
val DIFFICULTY_FLOOR_TARGET: BigInteger = CHECKPOINT_TARGET.shiftLeft(2)

/** The fields of an 80-byte block header. Hashes are in internal byte order. */
class Header(
    val version: Int,
    val prevHashInternal: ByteArray,
    val merkleRootInternal: ByteArray,
    val time: Long,
    val bits: Long,
    val nonce: Long,
    private val raw: ByteArray,
) {
    internal fun rawBytes(): ByteArray = raw.copyOf()
}

private fun doubleSha256(bytes: ByteArray): ByteArray {
    val digest = MessageDigest.getInstance("SHA-256")
    val first = digest.digest(bytes)
    return digest.digest(first)
}

object BlockHeaders {
    /** @throws IllegalArgumentException unless [bytes] has exactly 80 bytes. */
    fun parse(bytes: ByteArray): Header {
        require(bytes.size == HEADER_SIZE) { "a block header has exactly $HEADER_SIZE bytes" }

        fun le32(offset: Int): Long =
            (0..3).fold(0L) { acc, i ->
                acc or
                    ((bytes[offset + i].toLong() and 0xFF) shl (8 * i))
            }
        return Header(
            version = le32(0).toInt(),
            prevHashInternal = bytes.copyOfRange(4, 36),
            merkleRootInternal = bytes.copyOfRange(36, 68),
            time = le32(68),
            bits = le32(72),
            nonce = le32(76),
            raw = bytes.copyOf(),
        )
    }

    fun hashInternal(header: Header): ByteArray = doubleSha256(header.rawBytes())

    /** The target encoded by the compact `bits` field, `null` for a negative, zero or overflowing value. */
    fun targetFromBits(bits: Long): BigInteger? {
        if (bits !in 0..0xFFFFFFFFL) return null
        val exponent = (bits ushr 24).toInt()
        val mantissa = bits and 0x007FFFFF
        if (bits and 0x00800000 != 0L && mantissa != 0L) return null
        val target =
            if (exponent <= 3) {
                BigInteger.valueOf(mantissa ushr (8 * (3 - exponent)))
            } else {
                BigInteger.valueOf(mantissa).shiftLeft(8 * (exponent - 3))
            }
        return target.takeIf { it.signum() > 0 && it.bitLength() <= 256 }
    }

    /** `true` iff the header's hash (little-endian number) meets its own target, whatever that is. */
    fun meetsOwnTarget(header: Header): Boolean {
        val target = targetFromBits(header.bits) ?: return false
        return BigInteger(1, hashInternal(header).reversedArray()) <= target
    }

    /** Proof of work: the hash meets the header's target AND that target is not easier than [floorTarget]. */
    fun checkPow(
        header: Header,
        floorTarget: BigInteger,
    ): Boolean {
        val target = targetFromBits(header.bits) ?: return false
        return target <= floorTarget && meetsOwnTarget(header)
    }
}

object MerkleVerifier {
    /**
     * The merkle root that [branchInternal] yields for the transaction at position [pos].
     *
     * @throws IllegalArgumentException if [pos] does not fit a tree of that depth, or a hash has a wrong size
     */
    fun rootFor(
        txidInternal: ByteArray,
        pos: Int,
        branchInternal: List<ByteArray>,
    ): ByteArray {
        require(txidInternal.size == HASH_SIZE && branchInternal.all { it.size == HASH_SIZE }) { "bad hash size" }
        require(branchInternal.size <= HASH_SIZE) { "merkle branch too deep" }
        require(pos >= 0 && pos.toLong() < (1L shl branchInternal.size)) { "position outside the merkle tree" }
        var hash = txidInternal.copyOf()
        var index = pos
        for (sibling in branchInternal) {
            hash = if (index and 1 == 0) doubleSha256(hash + sibling) else doubleSha256(sibling + hash)
            index = index ushr 1
        }
        return hash
    }
}
