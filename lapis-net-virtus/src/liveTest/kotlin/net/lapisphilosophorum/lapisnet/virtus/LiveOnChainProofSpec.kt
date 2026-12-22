package net.lapisphilosophorum.lapisnet.virtus

import io.ipfs.cid.Cid
import io.ipfs.multihash.Multihash
import io.kotest.core.annotation.EnabledIf
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import net.lapisphilosophorum.lapisnet.chain.BlockHeaders
import net.lapisphilosophorum.lapisnet.chain.DIFFICULTY_FLOOR_TARGET
import net.lapisphilosophorum.lapisnet.chain.ElectrumMode
import net.lapisphilosophorum.lapisnet.chain.LiveCallLog
import net.lapisphilosophorum.lapisnet.chain.LiveElectrum
import net.lapisphilosophorum.lapisnet.chain.LiveElectrumGate
import net.lapisphilosophorum.lapisnet.chain.LiveRequestBudget
import net.lapisphilosophorum.lapisnet.chain.LiveTx
import net.lapisphilosophorum.lapisnet.chain.LiveVectors
import net.lapisphilosophorum.lapisnet.chain.TokenBucket
import net.lapisphilosophorum.lapisnet.chain.liveFailoverClient
import net.lapisphilosophorum.lapisnet.chain.liveHex
import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
import java.nio.file.Files

/**
 * OnChainProofVerifier on real transactions, through ONE failover client over three real servers (as
 * `OnChainProofVerifier.create()` builds it), throttled to more than one second per server.
 *
 * What this CAN show: no mainnet transaction has this project's `LNV1` commitment, so no record can reach
 * VERIFIED_ONCHAIN. But a record whose transaction is really in the chain still runs the whole inclusion path (history,
 * merkle proof, six headers with proof of work above the floor, the coinbase depth check) and is then settled with a
 * final reason and the real block time: WRONG_RECIPIENT with `blockTime` equal to the header's time proves that path
 * worked on real data. A lie would give no final result at all. What it CANNOT show: that an amount, a recipient and a
 * binding that are right are accepted (the live run only reaches the rejecting branch of `transactionFault`).
 */
@EnabledIf(LiveElectrumGate::class)
class LiveOnChainProofSpec :
    FunSpec({
        val budget = LiveRequestBudget(40)
        val log = LiveCallLog()
        val servers = LiveElectrum.servers()
        val client = liveFailoverClient(servers, budget, log)
        val dir = Files.createTempDirectory("lapis-live-virtus")
        val storeFile = dir.resolve("chain-verification.manifest")
        val verifier =
            OnChainProofVerifier(
                rpcFactory = { client },
                mode = ElectrumMode.CLEARNET,
                serverCount = servers.size,
                store = ChainVerificationStore(storeFile),
                clockMillis = System::currentTimeMillis,
                dispatcher = Dispatchers.IO.limitedParallelism(1),
                limits = VerifierLimits(),
                rateLimiter = TokenBucket(capacity = 1, perSecond = 1.0),
                floorTarget = DIFFICULTY_FLOOR_TARGET,
            )
        val payer = Secp256k1KeyPair.generate() // thrown away, never printed
        val view = Secp256k1KeyPair.generate().publicKey
        val cid = Cid.buildCidV1(Cid.Codec.Raw, Multihash.Type.sha2_256, ByteArray(32) { 1 })

        afterSpec {
            verifier.close() // closes the client
            runCatching { Files.walk(dir).sorted(Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) } }
            log.writeReport("virtus")
        }

        fun record(
            tx: LiveTx,
            outputIndex: Int,
        ): LtrRecord = LtrRecord.create(payer, cid, view, 1_000, OnChainProof(tx.txidInternal, outputIndex))

        /** Works on [record] until nothing is due (at most three jobs). */
        fun settle(record: LtrRecord): ProofStatus {
            verifier.enqueue(record)
            runBlocking { repeat(3) { if (!verifier.runDueJob()) return@runBlocking } }
            return verifier
                .statusOf(
                    record,
                ).also { println("output ${(record.proof as OnChainProof).outputIndex} -> $it") }
        }

        fun stored(): List<StoredResult> = ChainVerificationStore(storeFile).load()

        // the block time of the vector block, from a header of a server (not from the verifier)
        val blockTime by lazy {
            BlockHeaders.parse(client.blockHeaders(LiveVectors.VECTOR_BLOCK, 1).single()).time
        }

        test("a real transaction in the chain runs the whole inclusion path and is settled with the real block time") {
            val opReturn = LiveVectors.OP_RETURN_TX
            val status = settle(record(opReturn, LiveVectors.OP_RETURN_SMALL_HISTORY_OUTPUT_INDEX))
            // the commitment, recipient and amount cannot match a real mainnet payment: WRONG_RECIPIENT, but FINAL
            status.reason shouldBe ProofCheckReason.WRONG_RECIPIENT
            val result = stored().single { it.outpoint.txidHex == opReturn.txidInternal.liveHex() }
            result.reason shouldBe ProofCheckReason.WRONG_RECIPIENT
            result.blockTime shouldBe blockTime
        }

        test("the same holds for a native P2WPKH spend and its other outputs") {
            val spend = LiveVectors.P2WPKH_SPEND
            for (index in LiveVectors.P2WPKH_SPEND_OUTPUTS_WITH_SMALL_HISTORY) {
                settle(record(spend, index)).reason shouldBe ProofCheckReason.WRONG_RECIPIENT
            }
            stored().count { it.outpoint.txidHex == spend.txidInternal.liveHex() && it.blockTime == blockTime } shouldBe
                2
        }

        test(
            "an output index beyond the outputs is settled as BAD_OUTPUT_INDEX, an unknown transaction stays TX_NOT_FOUND",
        ) {
            val before = stored().size
            settle(record(LiveVectors.P2WPKH_SPEND, 7)).reason shouldBe ProofCheckReason.BAD_OUTPUT_INDEX
            stored().size shouldBe before + 1
            val unknown = LiveTx("unknown", 0, "42".repeat(32), 0)
            settle(record(unknown, 0)).reason shouldBe ProofCheckReason.TX_NOT_FOUND
            // not final: nothing is stored for it
            stored().size shouldBe before + 1
        }
    })
