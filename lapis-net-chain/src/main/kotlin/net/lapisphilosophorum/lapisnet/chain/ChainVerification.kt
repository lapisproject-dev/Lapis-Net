package net.lapisphilosophorum.lapisnet.chain

import java.math.BigInteger
import java.security.MessageDigest

private const val HEADER_SIZE = 80
private const val HASH_SIZE = 32

/** Number of chained proof-of-work headers (the transaction's block included) an on-chain proof needs. */
const val MIN_CONFIRMATIONS = 6

/** Height of the checkpoint block described at [DIFFICULTY_FLOOR_TARGET]. */
const val CHECKPOINT_HEIGHT = 950_000

/** Block time (epoch seconds) of the checkpoint block described at [DIFFICULTY_FLOOR_TARGET]. */
const val CHECKPOINT_TIME = 1_779_141_269L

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

/** Outcome of [HeaderChainChecks.verifyLinkedWindow]. */
sealed interface HeaderWindowResult {
    object Ok : HeaderWindowResult

    /** A header does not meet its own target, or its target is invalid. */
    object BadPow : HeaderWindowResult

    /** A header does not point at the hash of its predecessor. */
    object BrokenLink : HeaderWindowResult

    /** `bits` changed inside a retarget epoch, or by more than the factor four where an epoch starts. */
    object BadRetarget : HeaderWindowResult

    /** A header meets its own target, but that target is easier than the floor that was asked for. */
    object BelowFloor : HeaderWindowResult
}

/** Pure checks on a run of consecutive block headers. A server's answer is never trusted without them. */
object HeaderChainChecks {
    private const val RETARGET_INTERVAL = 2016

    /**
     * Checks [headers] (consecutive, the first at [firstHeight]): every header meets its own target (and, if
     * [floorTarget] is not `null`, that target is not easier than the floor), each one points at the hash of its
     * predecessor, `bits` stays the same inside a retarget epoch and changes by at most the factor four where one
     * starts (`height % 2016 == 0`).
     */
    fun verifyLinkedWindow(
        headers: List<Header>,
        firstHeight: Int,
        floorTarget: BigInteger?,
    ): HeaderWindowResult {
        for ((i, header) in headers.withIndex()) {
            if (!BlockHeaders.meetsOwnTarget(header)) return HeaderWindowResult.BadPow
            if (floorTarget != null && !BlockHeaders.checkPow(header, floorTarget)) return HeaderWindowResult.BelowFloor
            if (i == 0) continue
            val previous = headers[i - 1]
            if (!header.prevHashInternal.contentEquals(BlockHeaders.hashInternal(previous))) {
                return HeaderWindowResult.BrokenLink
            }
            val height = firstHeight + i
            if (height % RETARGET_INTERVAL != 0) {
                if (header.bits != previous.bits) return HeaderWindowResult.BadRetarget
            } else {
                val old = BlockHeaders.targetFromBits(previous.bits) ?: return HeaderWindowResult.BadRetarget
                val new = BlockHeaders.targetFromBits(header.bits) ?: return HeaderWindowResult.BadRetarget
                // the compact encoding rounds down, so the lower bound gets a little slack
                val slack = old.shiftRight(14)
                if (new > old.shiftLeft(2) || new.shiftLeft(2).add(slack) < old) return HeaderWindowResult.BadRetarget
            }
        }
        return HeaderWindowResult.Ok
    }

    /** Median of the times of [previous] (the up to eleven headers before a block, oldest first). */
    fun medianTimePast(previous: List<Header>): Long {
        if (previous.isEmpty()) return Long.MIN_VALUE
        val times = previous.takeLast(11).map { it.time }.sorted()
        return times[times.size / 2]
    }

    /** `true` iff [header]'s time is strictly after the median time past of [previous]. */
    fun timeAboveMtp(
        header: Header,
        previous: List<Header>,
    ): Boolean = header.time > medianTimePast(previous)
}
