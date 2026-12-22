package net.lapisphilosophorum.lapisnet.chain

import io.kotest.core.annotation.EnabledIf
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.ints.shouldBeGreaterThanOrEqual
import io.kotest.matchers.ints.shouldBeLessThanOrEqual
import io.kotest.matchers.shouldBe

/** What the quorum of the Karma verifier relies on: independent servers give identical answers about the chain. */
@EnabledIf(LiveElectrumGate::class)
class LiveCrossServerSpec :
    FunSpec({
        val servers = LiveElectrum.servers()
        val clients = servers.associateWith { ChainLive.client(it) }

        afterSpec {
            clients.values.forEach { it.close() }
            ChainLive.log.writeReport("chain-cross")
        }

        test("headers, coinbase and merkle proofs are byte-identical on every server that answers") {
            val tx = LiveVectors.P2WPKH_SPEND
            val answers = linkedMapOf<String, Map<String, String>>()
            val tips = linkedMapOf<String, Int>()
            for ((server, rpc) in clients) ChainLive.onServer(rpc) { tips[server.label] = it.tipHeight() }
            // the same height on every server: 10 blocks below the lowest tip
            val common = (tips.values.minOrNull() ?: 0) - 10
            for ((server, rpc) in clients) {
                if (server.label !in tips) continue
                ChainLive.onServer(rpc) {
                    val proof = it.transactionMerkle(tx.txidInternal, tx.height)
                    val coinbase = it.coinbaseProof(CHECKPOINT_HEIGHT)
                    answers[server.label] =
                        mapOf(
                            "header 950000" to it.blockHeaders(CHECKPOINT_HEIGHT, 1).single().liveHex(),
                            "header 945504" to it.blockHeaders(945_504, 1).single().liveHex(),
                            "header tip-10" to it.blockHeaders(common, 1).single().liveHex(),
                            "coinbase 950000" to
                                (
                                    coinbase.txidInternal.liveHex() +
                                        coinbase.branchInternal.joinToString { h -> h.liveHex() }
                                ),
                            "merkle" to
                                (proof.pos.toString() + proof.branchInternal.joinToString { h -> h.liveHex() }),
                        )
                }
            }
            println("answered: ${answers.keys}, tips: $tips")
            answers.size shouldBeGreaterThanOrEqual 2
            for (key in answers.values.first().keys) {
                val values = answers.values.map { it.getValue(key) }.toSet()
                println("$key: ${if (values.size == 1) "identical on ${answers.size} servers" else "DIFFERENT"}")
                values.size shouldBe 1
            }
            // the tip moves while the servers answer: a difference of two blocks is a race, not a disagreement
            (tips.values.max() - tips.values.min()) shouldBeLessThanOrEqual 2
        }
    })
