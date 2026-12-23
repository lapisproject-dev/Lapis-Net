package net.lapisphilosophorum.lapisnet.chain

import io.kotest.core.annotation.EnabledIf
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.ints.shouldBeGreaterThan
import io.kotest.matchers.shouldBe

/**
 * TLS (`ssl://`, system trust store, no pins) against the real servers: handshake, tip height and a header, and the
 * same header over plain TCP of the same server, byte for byte. At most four calls per server. A server whose
 * certificate the JDK does not trust (self-signed) is reported as "not trusted without a pin"; nothing is weakened.
 * Not run by `check`; opt in like the other live specs.
 */
@EnabledIf(LiveElectrumGate::class)
class LiveElectrumTlsSpec :
    FunSpec({
        val budget = LiveRequestBudget(24)
        val log = LiveCallLog()
        val pairs = LiveElectrum.DEFAULT_TLS_SERVERS.zip(LiveElectrum.servers())
        val opened = mutableListOf<ElectrumRpc>()

        afterSpec {
            opened.forEach { it.close() }
            log.writeReport("chain-tls")
        }

        for ((tlsServer, tcpServer) in pairs) {
            test("${tlsServer.label}: handshake, tip height and a header, identical to plain TCP") {
                val tls = liveClient(tlsServer, 6, budget, log).also { opened += it }
                val tcp = liveClient(tcpServer, 6, budget, log).also { opened += it }
                val tip =
                    try {
                        tls.tipHeight()
                    } catch (e: ElectrumRpcException) {
                        println("${tlsServer.label}: not trusted without a pin, or unreachable (${e.message})")
                        return@test
                    }
                tip shouldBeGreaterThan LiveVectors.EXPECTED_MIN_TIP
                val overTls = tls.blockHeaders(CHECKPOINT_HEIGHT, 1).single()
                val overTcp = tcp.blockHeaders(CHECKPOINT_HEIGHT, 1).single()
                overTls.liveHex() shouldBe overTcp.liveHex()
            }
        }
    })
