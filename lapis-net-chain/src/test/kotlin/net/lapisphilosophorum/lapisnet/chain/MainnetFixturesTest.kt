package net.lapisphilosophorum.lapisnet.chain

import fr.acinq.bitcoin.Transaction
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import java.security.MessageDigest

private const val FIRST = 945_495
private const val RETARGET = 945_504
private const val TX_BLOCK = 945_506
private const val MTP_FIRST = 949_989

private fun dsha(bytes: ByteArray): ByteArray {
    val sha = MessageDigest.getInstance("SHA-256")
    return sha.digest(sha.digest(bytes))
}

/**
 * The verification code on REAL proof of work: answers that three real Electrum servers gave on 2026-12-22 (public
 * mainnet data, see the fixture file). Unlike the fake chain, these headers have real difficulty and real retargets, so
 * a regression in target arithmetic, the retarget rule, the merkle path or the txid handling shows up in `check`.
 */
class MainnetFixturesTest :
    FunSpec({
        val rpc = MainnetFixture.rpc()
        val retargetWindow = rpc.blockHeaders(FIRST, 17).map { BlockHeaders.parse(it) }
        val txid = LiveVectors.P2WPKH_SPEND.txidInternal

        test("the checkpoint block is the real one: hash, bits, time, proof of work, floor") {
            val header = BlockHeaders.parse(rpc.blockHeaders(CHECKPOINT_HEIGHT, 1).single())
            BlockHeaders.hashInternal(header).reversedArray().liveHex() shouldBe LiveVectors.CHECKPOINT_HASH_DISPLAY
            header.bits shouldBe LiveVectors.CHECKPOINT_BITS
            header.time shouldBe CHECKPOINT_TIME
            BlockHeaders.checkPow(header, DIFFICULTY_FLOOR_TARGET) shouldBe true
            DIFFICULTY_FLOOR_TARGET shouldBe BlockHeaders.targetFromBits(header.bits)!!.shiftLeft(2)
        }

        test("the real retarget at 945504 passes, and the bits really change there") {
            retargetWindow.size shouldBe 17
            HeaderChainChecks.verifyLinkedWindow(retargetWindow, FIRST, DIFFICULTY_FLOOR_TARGET) shouldBe
                HeaderWindowResult.Ok
            val index = RETARGET - FIRST
            retargetWindow[index - 1].bits shouldBe 0x17020684L
            retargetWindow[index].bits shouldBe 0x17021369L
            (RETARGET % 2016) shouldBe 0
        }

        test("real headers are rejected when reordered, when their link or work is wrong, or below a harder floor") {
            val swapped =
                retargetWindow.toMutableList().also {
                    it[3] = retargetWindow[4]
                    it[4] = retargetWindow[3]
                }
            HeaderChainChecks.verifyLinkedWindow(swapped, FIRST, DIFFICULTY_FLOOR_TARGET) shouldBe
                HeaderWindowResult.BrokenLink
            // a header whose target field was made easier no longer matches its own work
            val raw = rpc.blockHeaders(FIRST, 17).map { it.copyOf() }
            raw[2][75] = (raw[2][75] + 1).toByte()
            val forged = raw.map { BlockHeaders.parse(it) }
            HeaderChainChecks.verifyLinkedWindow(forged, FIRST, DIFFICULTY_FLOOR_TARGET) shouldNotBe
                HeaderWindowResult.Ok
            // the floor is a quarter of the checkpoint's difficulty: a floor 16 times harder is not met by these headers
            HeaderChainChecks.verifyLinkedWindow(retargetWindow, FIRST, DIFFICULTY_FLOOR_TARGET.shiftRight(4)) shouldBe
                HeaderWindowResult.BelowFloor
        }

        test("the median time past rule holds for the checkpoint block on real timestamps") {
            val headers = rpc.blockHeaders(MTP_FIRST, 17).map { BlockHeaders.parse(it) }
            val index = CHECKPOINT_HEIGHT - MTP_FIRST
            HeaderChainChecks.timeAboveMtp(headers[index], headers.subList(0, index)) shouldBe true
            HeaderChainChecks.verifyLinkedWindow(headers, MTP_FIRST, DIFFICULTY_FLOOR_TARGET) shouldBe
                HeaderWindowResult.Ok
        }

        test("a real merkle proof reaches the block's root, at the depth the coinbase shows") {
            val header = retargetWindow[TX_BLOCK - FIRST]
            val proof = rpc.transactionMerkle(txid, TX_BLOCK)
            proof.pos shouldBe LiveVectors.P2WPKH_SPEND.position
            MerkleVerifier
                .rootFor(txid, proof.pos, proof.branchInternal)
                .contentEquals(header.merkleRootInternal) shouldBe true
            val coinbase = rpc.coinbaseProof(TX_BLOCK)
            MerkleVerifier
                .rootFor(coinbase.txidInternal, 0, coinbase.branchInternal)
                .contentEquals(header.merkleRootInternal) shouldBe true
            coinbase.branchInternal.size shouldBe proof.branchInternal.size
            // a wrong position, a cut-short branch and another txid never reach the root
            MerkleVerifier
                .rootFor(txid, proof.pos + 1, proof.branchInternal)
                .contentEquals(header.merkleRootInternal) shouldBe false
            MerkleVerifier
                .rootFor(txid, proof.pos, proof.branchInternal.dropLast(1))
                .contentEquals(header.merkleRootInternal) shouldBe false
            MerkleVerifier
                .rootFor(coinbase.txidInternal, proof.pos, proof.branchInternal)
                .contentEquals(header.merkleRootInternal) shouldBe false
        }

        test("a SegWit transaction's txid is not the hash of its full serialization, a legacy one's is") {
            val segwit = rpc.rawTransaction(txid)
            Transaction
                .read(segwit)
                .hash.value
                .toByteArray()
                .contentEquals(txid) shouldBe true
            dsha(segwit).contentEquals(txid) shouldBe false
            val legacyId = LiveVectors.LEGACY_TX.txidInternal
            dsha(rpc.rawTransaction(legacyId)).contentEquals(legacyId) shouldBe true
        }
    })
