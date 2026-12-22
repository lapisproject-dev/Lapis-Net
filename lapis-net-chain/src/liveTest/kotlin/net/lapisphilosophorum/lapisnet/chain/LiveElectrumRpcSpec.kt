package net.lapisphilosophorum.lapisnet.chain

import fr.acinq.bitcoin.Transaction
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.annotation.EnabledIf
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldContain
import io.kotest.matchers.ints.shouldBeGreaterThan
import io.kotest.matchers.ints.shouldBeLessThanOrEqual
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import net.lapisphilosophorum.lapisnet.identity.Secp256k1PublicKey
import java.math.BigInteger
import java.util.concurrent.ConcurrentHashMap

/** Every [ElectrumRpc] call of the production client, against each real server on its own, checked on real data. */
@EnabledIf(LiveElectrumGate::class)
class LiveElectrumRpcSpec :
    FunSpec({
        val servers = LiveElectrum.servers()
        val clients = servers.associateWith { ChainLive.client(it) }
        val tips = ConcurrentHashMap<String, Int>()

        afterSpec {
            clients.values.forEach { it.close() }
            ChainLive.log.writeReport("chain")
        }

        for (server in servers) {
            context(server.label) {
                val rpc = clients.getValue(server)

                test("tip height is plausible and the servers agree about it (see cross-server spec)") {
                    ChainLive.onServer(rpc) {
                        val tip = it.tipHeight()
                        tips[server.label] = tip
                        tip shouldBeGreaterThan LiveVectors.EXPECTED_MIN_TIP
                    }
                }

                test("the checkpoint header is the real block 950000 with the real proof of work") {
                    ChainLive.onServer(rpc) {
                        val raw = it.blockHeaders(CHECKPOINT_HEIGHT, 1)
                        raw.size shouldBe 1
                        val header = BlockHeaders.parse(raw.single())
                        BlockHeaders.hashInternal(header).reversedArray().liveHex() shouldBe
                            LiveVectors.CHECKPOINT_HASH_DISPLAY
                        header.bits shouldBe LiveVectors.CHECKPOINT_BITS
                        header.time shouldBe CHECKPOINT_TIME
                        BlockHeaders.checkPow(header, DIFFICULTY_FLOOR_TARGET) shouldBe true
                        val target: BigInteger = BlockHeaders.targetFromBits(header.bits)!!
                        DIFFICULTY_FLOOR_TARGET shouldBe target.shiftLeft(2)

                        val coinbase = it.coinbaseProof(CHECKPOINT_HEIGHT)
                        coinbase.branchInternal.size shouldBeGreaterThan 0
                        MerkleVerifier
                            .rootFor(coinbase.txidInternal, 0, coinbase.branchInternal)
                            .contentEquals(header.merkleRootInternal) shouldBe true
                    }
                }

                test("a transaction's merkle proof leads to the header's root, at the real depth") {
                    ChainLive.onServer(rpc) {
                        val tx = LiveVectors.P2WPKH_SPEND
                        val header = BlockHeaders.parse(it.blockHeaders(tx.height, 1).single())
                        val proof = it.transactionMerkle(tx.txidInternal, tx.height)
                        proof.blockHeight shouldBe tx.height
                        proof.pos shouldBe tx.position
                        val root = MerkleVerifier.rootFor(tx.txidInternal, proof.pos, proof.branchInternal)
                        root.contentEquals(header.merkleRootInternal) shouldBe true

                        val coinbase = it.coinbaseProof(tx.height)
                        proof.branchInternal.size shouldBe coinbase.branchInternal.size // CVE-2017-12842 depth check

                        // a wrong position, or a branch cut short, never reaches the root
                        val wrongPos = MerkleVerifier.rootFor(tx.txidInternal, proof.pos + 1, proof.branchInternal)
                        wrongPos.contentEquals(header.merkleRootInternal) shouldBe false
                        val shorter =
                            MerkleVerifier.rootFor(
                                tx.txidInternal,
                                proof.pos,
                                proof.branchInternal.dropLast(1),
                            )
                        shorter.contentEquals(header.merkleRootInternal) shouldBe false
                    }
                }

                test("raw transactions: txid is the hash without witness, a missing one is TxNotFound") {
                    ChainLive.onServer(rpc) {
                        val segwit = it.rawTransaction(LiveVectors.SEGWIT_TX.txidInternal)
                        Transaction
                            .read(segwit)
                            .hash.value
                            .toByteArray()
                            .contentEquals(LiveVectors.SEGWIT_TX.txidInternal) shouldBe true
                        // the hash of the full serialization is the wtxid, not the txid
                        ChainLive.dsha(segwit).contentEquals(LiveVectors.SEGWIT_TX.txidInternal) shouldBe false

                        val legacy = it.rawTransaction(LiveVectors.LEGACY_TX.txidInternal)
                        ChainLive.dsha(legacy).contentEquals(LiveVectors.LEGACY_TX.txidInternal) shouldBe true

                        // 32 bytes that are no transaction (the hash of a fixed text): how this server words "not found"
                        // is not visible by design, only that it is TxNotFound and nothing else
                        val unknown = ChainLive.dsha("lapis-net live suite: there is no such transaction".toByteArray())
                        shouldThrow<TxNotFoundException> { it.rawTransaction(unknown) }
                    }
                }

                test("the history of a script lists the spend with its height") {
                    ChainLive.onServer(rpc) {
                        val pubkey = Secp256k1PublicKey(LiveVectors.P2WPKH_SPEND_PUBKEY.liveUnhex())
                        val history = it.scriptHashHistory(BitcoinAddressDerivation.electrumScriptHash(pubkey))
                        history.size shouldBeLessThanOrEqual 1_000
                        history.map { entry -> entry.txidInternal.liveHex() to entry.height } shouldContain
                            (LiveVectors.P2WPKH_SPEND.txidInternal.liveHex() to LiveVectors.P2WPKH_SPEND.height)
                        history.first { entry -> entry.height == LiveVectors.P2WPKH_SPEND.height } shouldNotBe null
                    }
                }
            }
        }
    })
