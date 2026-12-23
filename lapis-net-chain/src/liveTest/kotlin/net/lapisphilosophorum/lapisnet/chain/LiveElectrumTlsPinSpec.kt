package net.lapisphilosophorum.lapisnet.chain

import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.annotation.EnabledIf
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.ints.shouldBeGreaterThan
import io.kotest.matchers.shouldBe

/**
 * Pin path against the real servers whose certificates are self-signed (the JDK rejects them without a pin, see
 * [LiveElectrumTlsSpec]). The pins below were read from the servers on 2026-12-23 (first observation over an
 * unauthenticated channel, so they prove the code path, not the server identity). A server that rotates its
 * certificate makes the "right pin" test fail on purpose. Not run by `check`; opt in like the other live specs.
 */
@EnabledIf(LiveElectrumGate::class)
class LiveElectrumTlsPinSpec :
    FunSpec({
        val budget = LiveRequestBudget(24)
        val log = LiveCallLog()
        val opened = mutableListOf<ElectrumRpc>()

        afterSpec {
            opened.forEach { it.close() }
            log.writeReport("chain-tls-pin")
        }

        val pinned =
            listOf(
                Triple(
                    "bitcoin.lu.ke",
                    "83a7bcc8efa492d08f35b05bf1556bb261433d60d04685decf37e9883e32a0aa",
                    "4bcd748eb934a116fd6e8d08d321ac2bbe0350e156b621929cca5518bca7364f",
                ),
                Triple(
                    "electrum.bitaroo.net",
                    "019e704aa5ec037d1b82a2931423e78e2dc295b1a7c4f67b233d29f479443bcc",
                    "4b7ea68d5e91d87ce0df8662079825410a5859c15eaeab3c3184b5e0beb26bd3",
                ),
            )

        fun client(entry: String): ThrottledElectrumRpc {
            val server = LiveServer("TLS pin $entry".substringBefore("/"), ElectrumServerConfig.parse(entry))
            return liveClient(server, 6, budget, log).also { opened += it }
        }

        for ((host, spki, cert) in pinned) {
            test("$host: right SPKI pin and right certificate pin are accepted, header equals plain TCP") {
                val tcp = client("tcp://$host:50001")
                val expected = tcp.blockHeaders(CHECKPOINT_HEIGHT, 1).single().liveHex()
                for (pin in listOf("spki-sha256=$spki", "cert-sha256=$cert")) {
                    val tls = client("ssl://$host:50002/$pin")
                    tls.tipHeight() shouldBeGreaterThan LiveVectors.EXPECTED_MIN_TIP
                    tls.blockHeaders(CHECKPOINT_HEIGHT, 1).single().liveHex() shouldBe expected
                }
            }

            test("$host: a wrong pin is rejected and nothing is answered") {
                val wrong = spki.take(63) + (if (spki.last() == '0') "1" else "0")
                val tls = client("ssl://$host:50002/spki-sha256=$wrong")
                shouldThrow<ElectrumRpcException> { tls.tipHeight() }
            }
        }
    })
