package net.lapisphilosophorum.lapisnet.chain

import fr.acinq.bitcoin.Transaction
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.booleans.shouldBeFalse
import io.kotest.matchers.booleans.shouldBeTrue
import io.kotest.matchers.shouldBe
import java.math.BigInteger
import java.security.MessageDigest

private fun hex(value: String): ByteArray =
    ByteArray(value.length / 2) { i -> value.substring(2 * i, 2 * i + 2).toInt(16).toByte() }

private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

private fun dsha(bytes: ByteArray): ByteArray {
    val sha = MessageDigest.getInstance("SHA-256")
    return sha.digest(sha.digest(bytes))
}

private const val GENESIS_TXID = "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"

private val GENESIS_COINBASE =
    "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff4d04ffff001d0104455468652054" +
        "696d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e206272696e6b206f66207365636f6e64206261696c6f7574" +
        "20666f722062616e6b73ffffffff0100f2052a01000000434104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea" +
        "1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac00000000"

private val GENESIS_HEADER =
    "01000000" + "00".repeat(32) + "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a" +
        "29ab5f49" + "ffff001d" + "1dac2b7c"

/** Mainnet block 950000. */
private const val RECENT_HEADER =
    "0080982b86f2455b3d0f7057324321ca8842f68cc5ed282784df000000000000000000005f738ece06d4eee34eabf77f779ab25a7e5" +
        "7219b6f8ebdc9c556734b68db8102958a0b6a790f021746ca6d19"

class ChainVerificationTest :
    FunSpec({
        test("a txid is the reverse of the explorer hex in internal byte order") {
            val tx = Transaction.read(hex(GENESIS_COINBASE))
            tx.txid.toString() shouldBe GENESIS_TXID
            tx.hash.value
                .toByteArray()
                .toHex() shouldBe hex(GENESIS_TXID).reversedArray().toHex()
        }

        test("the genesis header parses, hashes and meets its own target") {
            val header = BlockHeaders.parse(hex(GENESIS_HEADER))
            header.time shouldBe 1231006505L
            header.bits shouldBe 0x1d00ffffL
            BlockHeaders.hashInternal(header).reversedArray().toHex() shouldBe
                "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
            BlockHeaders.meetsOwnTarget(header).shouldBeTrue()
            shouldThrow<IllegalArgumentException> { BlockHeaders.parse(ByteArray(81)) }
        }

        test("compact bits reject negative, zero and overflowing targets") {
            BlockHeaders.targetFromBits(0x1d00ffffL) shouldBe BigInteger.valueOf(0xffff).shiftLeft(208)
            BlockHeaders.targetFromBits(0x03123456L) shouldBe BigInteger.valueOf(0x123456)
            BlockHeaders.targetFromBits(0x1d800001L) shouldBe null
            BlockHeaders.targetFromBits(0L) shouldBe null
            BlockHeaders.targetFromBits(0x23000001L) shouldBe null
            BlockHeaders.targetFromBits(-1L) shouldBe null
        }

        test("the production difficulty floor passes a real 2026 header and rejects the genesis header") {
            val recent = BlockHeaders.parse(hex(RECENT_HEADER))
            BlockHeaders.hashInternal(recent).reversedArray().toHex() shouldBe
                "000000000000000000010b93c9ea1c29fea277383f0f7d1f26de8b5802e885ff"
            BlockHeaders.checkPow(recent, DIFFICULTY_FLOOR_TARGET).shouldBeTrue()
            BlockHeaders.checkPow(BlockHeaders.parse(hex(GENESIS_HEADER)), DIFFICULTY_FLOOR_TARGET).shouldBeFalse()
        }

        test("the merkle root follows the position through a tree with an odd level") {
            val leaves = (1..3).map { ByteArray(32) { _ -> it.toByte() } }
            val left = dsha(leaves[0] + leaves[1])
            val right = dsha(leaves[2] + leaves[2])
            val root = dsha(left + right)

            MerkleVerifier.rootFor(leaves[0], 0, listOf(leaves[1], right)).toHex() shouldBe root.toHex()
            MerkleVerifier.rootFor(leaves[1], 1, listOf(leaves[0], right)).toHex() shouldBe root.toHex()
            MerkleVerifier.rootFor(leaves[2], 2, listOf(leaves[2], left)).toHex() shouldBe root.toHex()
            (MerkleVerifier.rootFor(leaves[0], 1, listOf(leaves[1], right)).toHex() == root.toHex()).shouldBeFalse()
            shouldThrow<IllegalArgumentException> { MerkleVerifier.rootFor(leaves[0], 4, listOf(leaves[1], right)) }
            shouldThrow<IllegalArgumentException> { MerkleVerifier.rootFor(leaves[0], -1, listOf(leaves[1])) }
        }

        test("the transport policy never allows a direct connection in anonymity mode without the opt-in") {
            val servers = listOf(ElectrumServerConfig("127.0.0.1", 50001))
            val socks = SocksProxyConfig("127.0.0.1", 9050)
            for (anonymity in listOf(false, true)) {
                for (allow in listOf(false, true)) {
                    ElectrumTransportPolicy.resolveMode(emptyList(), socks, anonymity, allow) shouldBe
                        ElectrumMode.NONE
                    ElectrumTransportPolicy.resolveMode(servers, socks, anonymity, allow) shouldBe ElectrumMode.SOCKS
                    ElectrumTransportPolicy.resolveMode(servers, null, anonymity, allow) shouldBe
                        if (anonymity && !allow) ElectrumMode.BLOCKED_BY_ANONYMITY else ElectrumMode.CLEARNET
                }
            }
        }
    })
