package net.lapisphilosophorum.lapisnet.chain

import io.kotest.core.annotation.EnabledIf
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.ints.shouldBeLessThanOrEqual
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe

/** The header chain checks on real runs of headers: retargets, median time past, the tip, the floor. */
@EnabledIf(LiveElectrumGate::class)
class LiveHeaderChainSpec :
    FunSpec({
        val servers = LiveElectrum.servers()
        val clients = servers.associateWith { ChainLive.client(it) }

        afterSpec {
            clients.values.forEach { it.close() }
            ChainLive.log.writeReport("chain-headers")
        }

        for (server in servers) {
            context(server.label) {
                val rpc = clients.getValue(server)

                test("the real retarget windows around 945504 and 949536 pass, and bits really change there") {
                    ChainLive.onServer(rpc) {
                        for (retarget in LiveVectors.RETARGET_HEIGHTS) {
                            retarget % 2016 shouldBe 0
                            val first = retarget - 6
                            val headers = ChainLive.headers(it, first, 12)
                            headers.size shouldBe 12
                            HeaderChainChecks.verifyLinkedWindow(headers, first, DIFFICULTY_FLOOR_TARGET) shouldBe
                                HeaderWindowResult.Ok
                            // the epoch starts at index 6: bits are the same before it and may change there
                            headers
                                .subList(0, 6)
                                .map { h -> h.bits }
                                .toSet()
                                .size shouldBe 1
                            headers
                                .subList(6, 12)
                                .map { h -> h.bits }
                                .toSet()
                                .size shouldBe 1
                            println(
                                "${server.label}: retarget $retarget bits ${headers[5].bits.toString(
                                    16,
                                )} -> ${headers[6].bits.toString(16)}",
                            )
                        }
                        // at least one of the two real retargets changed bits (the difficulty is never constant for 4032 blocks)
                        val changed =
                            LiveVectors.RETARGET_HEIGHTS.count { retarget ->
                                val h = ChainLive.headers(it, retarget - 1, 2)
                                h[0].bits != h[1].bits
                            }
                        changed shouldNotBe 0
                    }
                }

                test("the median time past rule holds for the checkpoint block") {
                    ChainLive.onServer(rpc) {
                        val headers = ChainLive.headers(it, CHECKPOINT_HEIGHT - 11, 12)
                        headers.size shouldBe 12
                        HeaderChainChecks.timeAboveMtp(headers[11], headers.subList(0, 11)) shouldBe true
                    }
                }

                test("the tip's run of headers is linked and above the difficulty floor, and nothing lies beyond it") {
                    ChainLive.onServer(rpc) {
                        val tip = it.tipHeight()
                        val headers = ChainLive.headers(it, tip - 5, 6)
                        headers.size shouldBe 6
                        HeaderChainChecks.verifyLinkedWindow(headers, tip - 5, DIFFICULTY_FLOOR_TARGET) shouldBe
                            HeaderWindowResult.Ok
                        val beyond = it.blockHeaders(tip - 2, 6).size
                        val tipAfter = it.tipHeight()
                        // at most the blocks up to the tip as it is now: no confirmation beyond the tip is invented
                        beyond shouldBeLessThanOrEqual (tipAfter - (tip - 2) + 1)
                    }
                }
            }
        }
    })
